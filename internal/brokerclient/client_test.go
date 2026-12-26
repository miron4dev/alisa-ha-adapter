//go:build unix

package brokerclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/miron4dev/alisa-ha-adapter/internal/brokerproto"
	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock { return &fakeClock{now: t} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type testPKI struct {
	caCert     *x509.Certificate
	caPEM      []byte
	caPool     *x509.CertPool
	serverCert tls.Certificate
	clientCert tls.Certificate
	clientPEM  []byte
	clientKey  []byte
}

func newTestPKI(t *testing.T, now time.Time) *testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Broker CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	makeLeaf := func(serial int64, cn string, eku x509.ExtKeyUsage) (tls.Certificate, []byte, []byte) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			DNSNames:     []string{"localhost"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		pkcs8, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		pair.Leaf, _ = x509.ParseCertificate(der)
		return pair, certPEM, keyPEM
	}

	srvCert, _, _ := makeLeaf(2, "broker.local", x509.ExtKeyUsageServerAuth)
	cliCert, cliPEM, cliKey := makeLeaf(3, "adapter.local", x509.ExtKeyUsageClientAuth)
	return &testPKI{
		caCert:     caCert,
		caPEM:      caPEM,
		caPool:     pool,
		serverCert: srvCert,
		clientCert: cliCert,
		clientPEM:  cliPEM,
		clientKey:  cliKey,
	}
}

func TestBrokerClientRejectsExcessivePermitTTLAndRetainsOrphanOnDrop(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	clk := newFakeClock(now)
	pki := newTestPKI(t, now)

	instFP := storage.Digest(sha256.Sum256([]byte("inst")))
	mapFP := storage.Digest(sha256.Sum256([]byte("map")))
	const (
		drop              = 1
		duplicate         = 2
		missingHandoff    = 3
		wrongAction       = 4
		acknowledged      = 5
		nullHandoff       = 6
		wrongPermit       = 7
		wrongMapping      = 8
		wrongInstallation = 9
		doneSuccess       = 10
		brokerStoreErr    = 11
		adapterDeny       = 12
		adapterStoreErr   = 13
	)
	var mode atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer func() { _ = conn.CloseNow() }()
		_, _, err = conn.Read(r.Context())
		if err != nil {
			return
		}
		current := mode.Load()
		switch current {
		case 0:
			raw, _ := jsonv2.Marshal(brokerproto.PermitRequest{
				Type: "permit_request", ActionID: "0123456789abcdef0123456789abcdef",
				Seq: 1, Stage: homeassistant.StagePostWrite, TTLMS: 500,
			})
			_ = conn.Write(r.Context(), websocket.MessageText, raw)
			_, _, _ = conn.Read(r.Context())
		default:
			raw, _ := jsonv2.Marshal(brokerproto.PermitRequest{
				Type: "permit_request", ActionID: "fedcba9876543210fedcba9876543210",
				Seq: 1, Stage: homeassistant.StagePostWrite, TTLMS: 100,
			})
			_ = conn.Write(r.Context(), websocket.MessageText, raw)
			_, repRaw, _ := conn.Read(r.Context())
			cf, _ := brokerproto.DecodeClientActionFrame(repRaw)
			switch current {
			case drop:
				return
			case duplicate:
			case wrongPermit:
				raw, _ = jsonv2.Marshal(brokerproto.PermitRequest{Type: "permit_request", ActionID: "0123456789abcdef0123456789abcdef", Seq: 2, Stage: homeassistant.StageGDial, TTLMS: 100})
			case doneSuccess:
				appr := thermostat.Approval{
					Limits: device.Limits{Min: "16", Max: "24", Step: "0.5"},
					Range:  device.Range{Min: "17", Max: "22", Precision: "0.5"},
				}
				raw, _ = jsonv2.Marshal(brokerproto.ActionResultFrame{
					Type: "action_result", ActionID: "fedcba9876543210fedcba9876543210",
					HandedOff: true, Outcome: brokerproto.OutcomeDone, Target: json.Number("21"),
					Approval: brokerproto.ToWireApproval(appr), InstallationFP: instFP, MappingFP: mapFP,
				})
			case brokerStoreErr:
				raw, _ = jsonv2.Marshal(brokerproto.ActionResultFrame{
					Type: "action_result", ActionID: "fedcba9876543210fedcba9876543210",
					HandedOff: false, Outcome: brokerproto.OutcomeUncertain, ErrKind: brokerproto.ErrKindBrokerStorageInvalid,
					InstallationFP: instFP, MappingFP: mapFP,
				})
			case adapterDeny:
				ek := brokerproto.ErrKindDenied
				if cf.Reply != nil && cf.Reply.Allow {
					ek = ""
				}
				raw, _ = jsonv2.Marshal(brokerproto.ActionResultFrame{
					Type: "action_result", ActionID: "fedcba9876543210fedcba9876543210",
					HandedOff: false, Outcome: brokerproto.OutcomeNotSent, ErrKind: ek,
					InstallationFP: instFP, MappingFP: mapFP,
				})
			case adapterStoreErr:
				raw, _ = jsonv2.Marshal(brokerproto.ActionResultFrame{
					Type: "action_result", ActionID: "fedcba9876543210fedcba9876543210",
					HandedOff: false, Outcome: brokerproto.OutcomeNotSent, ErrKind: brokerproto.ErrKindAdapterStorageInvalid,
					InstallationFP: instFP, MappingFP: mapFP,
				})
			default:
				result := map[string]any{"type": "action_result", "action_id": "fedcba9876543210fedcba9876543210", "outcome": brokerproto.OutcomeNotSent, "code": "DEVICE_UNREACHABLE", "installation_fp": instFP, "mapping_fp": mapFP, "handed_off": false}
				switch current {
				case missingHandoff:
					delete(result, "handed_off")
				case nullHandoff:
					result["handed_off"] = nil
				case wrongMapping:
					result["mapping_fp"] = instFP
				case wrongInstallation:
					result["installation_fp"] = mapFP
				case wrongAction:
					result["action_id"] = "0123456789abcdef0123456789abcdef"
				}
				raw, _ = jsonv2.Marshal(result)
			}
			_ = conn.Write(r.Context(), websocket.MessageText, raw)
			_, _, _ = conn.Read(r.Context())
		}
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pki.serverCert},
		ClientAuth:   tls.NoClientCert,
	}
	srv.StartTLS()
	defer srv.Close()

	client, err := New(config.Broker{
		URL:         srv.URL,
		Roots:       pki.caPool,
		Certificate: pki.clientCert,
	}, ClientOptions{Now: clk.Now, DrainWait: 50 * time.Millisecond})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	client.mu.Lock()
	client.confirmed = true
	client.latest = &brokerproto.SnapshotFrame{ProtocolVersion: 1, Type: "snapshot", InstallationFP: instFP, Ready: true, Devices: []brokerproto.SnapshotDevice{{ID: "t1", MappingFP: mapFP}}}
	client.mu.Unlock()

	gen := storage.Digest(sha256.Sum256([]byte("gen")))
	id := oauth.Identity{Binding: instFP, Generation: gen}
	req := thermostat.Request{Capability: "devices.capabilities.range", Instance: "temperature", Value: json.RawMessage("21"), Relative: json.RawMessage("false")}

	// Happy path + approval parse.
	mode.Store(doneSuccess)
	rOK := client.ExecuteThermostatAction(context.Background(), id, func(_ context.Context, check func() error) error { return check() }, "t1", instFP, mapFP, req)
	if !rOK.HandedOff || rOK.Outcome != homeassistant.OutcomeDone || rOK.Target != "21" || rOK.Approval.Range.Max != "22" {
		t.Fatalf("doneSuccess: %+v", rOK)
	}
	clk.Advance(2 * time.Second)
	client.tracker.OnBrokerFrame(clk.Now())
	clk.Advance(time.Second)

	// Broker storage error degrades Broker without returning storage.ErrInvalid on Adapter.
	mode.Store(brokerStoreErr)
	rBS := client.ExecuteThermostatAction(context.Background(), id, nil, "t1", instFP, mapFP, req)
	if rBS.Outcome != homeassistant.OutcomeUncertain || errors.Is(rBS.Err, storage.ErrInvalid) {
		t.Fatalf("brokerStoreErr: %+v", rBS)
	}

	// Adapter auth deny & adapter storage failure propagate exact sentinels.
	mode.Store(adapterDeny)
	rDeny := client.ExecuteThermostatAction(context.Background(), id, func(context.Context, func() error) error { return oauth.ErrDenied }, "t1", instFP, mapFP, req)
	if !errors.Is(rDeny.Err, oauth.ErrDenied) {
		t.Fatalf("adapterDeny: %+v", rDeny)
	}
	mode.Store(adapterStoreErr)
	rStore := client.ExecuteThermostatAction(context.Background(), id, func(context.Context, func() error) error { return storage.ErrInvalid }, "t1", instFP, mapFP, req)
	if !errors.Is(rStore.Err, storage.ErrInvalid) {
		t.Fatalf("adapterStoreErr: %+v", rStore)
	}

	// Mode 0: ttl_ms=500 rejected without calling authorize.
	mode.Store(0)
	var authCalled atomic.Bool
	r0 := client.ExecuteThermostatAction(context.Background(), id, func(_ context.Context, check func() error) error {
		authCalled.Store(true)
		return check()
	}, "t1", instFP, mapFP, req)
	if authCalled.Load() || r0.HandedOff || r0.Outcome != homeassistant.OutcomeNotSent {
		t.Fatalf("ttl_ms > MaxPermitTTL must be rejected before authorize: called=%v res=%+v", authCalled.Load(), r0)
	}

	// Mode 1: Drop after post_write -> OutcomeUncertain + HandedOff=true + orphaned permit retained.
	mode.Store(drop)
	r1 := client.ExecuteThermostatAction(context.Background(), id, func(_ context.Context, check func() error) error { return check() }, "t1", instFP, mapFP, req)
	if r1.Outcome != homeassistant.OutcomeUncertain || !r1.HandedOff {
		t.Fatalf("dropped post_write: %+v", r1)
	}
	rep := client.DrainActions(context.Background(), storage.Digest{}, storage.Digest{})
	if rep.Uncertain != 1 || len(rep.ActionIDs) != 1 || rep.ActionIDs[0] != "fedcba9876543210fedcba9876543210" {
		t.Fatalf("expected retained orphan with early action_id: %+v", rep)
	}
	clk.Advance(500 * time.Millisecond)
	client.tracker.OnBrokerFrame(clk.Now())
	clk.Advance(500 * time.Millisecond)
	if rep2 := client.DrainActions(context.Background(), storage.Digest{}, storage.Digest{}); rep2.Uncertain != 1 {
		t.Fatalf("snapshot before budget expiry prematurely cleared orphan: %+v", rep2)
	}
	clk.Advance(5 * time.Second)
	if rep3 := client.DrainActions(context.Background(), storage.Digest{}, storage.Digest{}); rep3.Uncertain != 1 {
		t.Fatalf("paused Broker must NOT clear orphan: %+v", rep3)
	}
	client.tracker.OnBrokerFrame(clk.Now())
	clk.Advance(50 * time.Millisecond)
	if rep4 := client.DrainActions(context.Background(), storage.Digest{}, storage.Digest{}); rep4.Uncertain != 1 {
		t.Fatalf("orphan cleared before permitTTL: %+v", rep4)
	}
	clk.Advance(60 * time.Millisecond)
	if rep5 := client.DrainActions(context.Background(), storage.Digest{}, storage.Digest{}); rep5.Uncertain != 0 || rep5.HandedOff != 0 {
		t.Fatalf("expected orphan cleared after permitTTL: %+v", rep5)
	}

	for _, tc := range []struct {
		name string
		mode int32
	}{
		{"explicit false", acknowledged},
		{"missing handoff", missingHandoff},
		{"null handoff", nullHandoff},
		{"unrelated result", wrongAction},
		{"duplicate sequence", duplicate},
		{"changed permit id", wrongPermit},
		{"wrong mapping", wrongMapping},
		{"wrong installation", wrongInstallation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mode.Store(tc.mode)
			calls := 0
			res := client.ExecuteThermostatAction(t.Context(), id, func(_ context.Context, check func() error) error { calls++; return check() }, "t1", instFP, mapFP, req)
			report := client.DrainActions(t.Context(), gen, storage.Digest{})
			if calls != 1 {
				t.Errorf("authorized %d permits", calls)
			}
			if tc.mode == acknowledged {
				if res.HandedOff || res.Outcome != homeassistant.OutcomeNotSent || report.Uncertain != 0 {
					t.Errorf("explicit acknowledgement: %+v %+v", res, report)
				}
			} else if !res.HandedOff || res.Outcome != homeassistant.OutcomeUncertain || report.Uncertain != 1 || len(report.ActionIDs) != 1 || report.ActionIDs[0] != "fedcba9876543210fedcba9876543210" {
				t.Errorf("lost outstanding permit: %+v %+v", res, report)
			}
			clk.Advance(2 * time.Second)
			client.tracker.OnBrokerFrame(clk.Now())
			clk.Advance(time.Second)
		})
	}
}

func TestBrokerClientEdgeCasesCancelDrainAndTLS(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	clk := newFakeClock(now)
	pki := newTestPKI(t, now)

	if _, err := New(config.Broker{URL: "http://bad"}, ClientOptions{}); err == nil {
		t.Fatalf("expected error on non-HTTPS broker URL")
	}
	if _, err := New(config.Broker{URL: "https://127.0.0.1:8443"}, ClientOptions{}); err == nil {
		t.Fatalf("expected error on nil Roots")
	}

	// ReloadTLS happy path & error path.
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.crt")
	certPath := filepath.Join(dir, "cli.crt")
	keyPath := filepath.Join(dir, "cli.key")
	_ = os.WriteFile(caPath, pki.caPEM, 0o644)
	_ = os.WriteFile(certPath, pki.clientPEM, 0o644)
	_ = os.WriteFile(keyPath, pki.clientKey, 0o600)

	// Server cert without serverAuth EKU must be rejected.
	badSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	badSrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pki.clientCert}, // clientAuth only
	}
	badSrv.StartTLS()
	defer badSrv.Close()

	badCli, err := New(config.Broker{
		URL:            badSrv.URL,
		CAFile:         caPath,
		ClientCertFile: certPath,
		ClientKeyFile:  keyPath,
		Roots:          pki.caPool,
		Certificate:    pki.clientCert,
	}, ClientOptions{Now: clk.Now})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := badCli.ReloadTLS(); err != nil {
		t.Fatalf("ReloadTLS: %v", err)
	}
	if badCli.String() != "[redacted]" || badCli.GoString() != "[redacted]" || badCli.LogValue().String() != "[redacted]" {
		t.Fatal("broker client must redact credentials")
	}
	if badCli.Origin() == "" {
		t.Fatalf("expected non-empty Origin")
	}
	if _, err := badCli.Check(context.Background()); err == nil {
		t.Fatalf("expected Client to reject Broker cert missing serverAuth EKU")
	}

	// Approvals lifecycle helpers.
	appr := thermostat.Approval{
		Limits: device.Limits{Min: "16", Max: "24", Step: "0.5"},
		Range:  device.Range{Min: "17", Max: "22", Precision: "0.5"},
	}
	badCli.RestoreApprovals(map[string]thermostat.Approval{"t1": appr})
	if got, ok := badCli.ThermostatApproval("t1"); !ok || got != appr {
		t.Fatalf("ThermostatApproval: got=%+v ok=%v", got, ok)
	}
	badCli.ReplaceApprovals(&brokerproto.SnapshotFrame{Devices: []brokerproto.SnapshotDevice{{ID: "t1", Thermostat: &brokerproto.ThermostatView{Approval: brokerproto.ToWireApproval(appr)}}}})
	if got, ok := badCli.ThermostatApproval("t1"); !ok || got != appr {
		t.Fatalf("ReplaceApprovals: got=%+v ok=%v", got, ok)
	}
	badCli.ReplaceApprovals(&brokerproto.SnapshotFrame{Devices: []brokerproto.SnapshotDevice{{ID: "t1", Thermostat: &brokerproto.ThermostatView{}}}})
	if _, ok := badCli.ThermostatApproval("t1"); ok {
		t.Fatal("retained missing approval")
	}
	badCli.ClearApprovals()
	if _, ok := badCli.ThermostatApproval("t1"); ok {
		t.Fatalf("expected ClearApprovals to empty approvals")
	}

	// Unconfirmed ExecuteThermostatAction returns OutcomeNotSent / DEVICE_UNREACHABLE immediately.
	resUnconf := badCli.ExecuteThermostatAction(context.Background(), oauth.Identity{}, nil, "t1", storage.Digest{}, storage.Digest{}, thermostat.Request{})
	if resUnconf.Outcome != homeassistant.OutcomeNotSent || resUnconf.Code != "DEVICE_UNREACHABLE" {
		t.Fatalf("unconfirmed action: %+v", resUnconf)
	}

	// /v1/check & /v1/stream status codes and happy path.
	instFP := storage.Digest(sha256.Sum256([]byte("inst-stream")))
	mapFP := storage.Digest(sha256.Sum256([]byte("map-stream")))
	validSnap, _ := jsonv2.Marshal(brokerproto.SnapshotFrame{
		ProtocolVersion: brokerproto.ProtocolVersion, Type: "snapshot", InstallationFP: instFP, Generation: 1, Ready: true,
		Devices: []brokerproto.SnapshotDevice{{ID: "s1", Type: device.ClimateSensor, MappingFP: mapFP, Online: true}},
	})
	var checkStatus atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/check", func(w http.ResponseWriter, _ *http.Request) {
		st := int(checkStatus.Load())
		if st == http.StatusOK {
			_, _ = w.Write(validSnap)
			return
		}
		if st == http.StatusFound {
			w.Header().Set("Location", "https://example.invalid/")
		}
		w.WriteHeader(st)
	})
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		st := int(checkStatus.Load())
		if st != http.StatusOK {
			w.WriteHeader(st)
			return
		}
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer func() { _ = conn.CloseNow() }()
		_ = conn.Write(r.Context(), websocket.MessageText, validSnap)
		_, _, _ = conn.Read(r.Context())
	})
	checkSrv := httptest.NewUnstartedServer(mux)
	checkSrv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pki.serverCert}}
	checkSrv.StartTLS()
	defer checkSrv.Close()

	cli, err := New(config.Broker{URL: checkSrv.URL, Roots: pki.caPool, Certificate: pki.clientCert}, ClientOptions{
		Now: clk.Now, DrainWait: 40 * time.Millisecond, PingInterval: 50 * time.Millisecond, PongTimeout: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkStatus.Store(http.StatusOK)
	if snap, err := cli.Check(context.Background()); err != nil || !snap.Ready {
		t.Fatalf("200 check: snap=%+v err=%v", snap, err)
	}
	checkStatus.Store(http.StatusUnauthorized)
	if _, err := cli.Check(context.Background()); !errors.Is(err, ErrBrokerUnauthorized) {
		t.Fatalf("401 check: got %v want ErrBrokerUnauthorized", err)
	}
	checkStatus.Store(http.StatusServiceUnavailable)
	if _, err := cli.Check(context.Background()); !errors.Is(err, ErrBrokerUnavailable) {
		t.Fatalf("503 check: got %v want ErrBrokerUnavailable", err)
	}
	checkStatus.Store(http.StatusFound)
	if _, err := cli.Check(context.Background()); !errors.Is(err, ErrBrokerUnavailable) {
		t.Fatalf("302 redirect check: got %v want ErrBrokerUnavailable", err)
	}

	// Happy RunStream snapshot delivery + StreamStatus.
	checkStatus.Store(http.StatusOK)
	sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
	var gotReady bool
	_ = cli.RunStream(sctx, func(ev StreamEvent) {
		if ev.Connected && ev.Confirmed && ev.Frame != nil && ev.Frame.Ready {
			gotReady = true
			if conn, cred := cli.StreamStatus(); !conn || cred != "accepted" {
				t.Errorf("StreamStatus: conn=%v cred=%q", conn, cred)
			}
			scancel()
		}
	})
	scancel()
	if !gotReady {
		t.Fatal("RunStream did not deliver confirmed snapshot")
	}

	for _, tc := range []struct {
		status    int32
		wantFault string
	}{
		{http.StatusUnauthorized, "broker_unauthorized"},
		{http.StatusConflict, "broker_stream_conflict"},
		{http.StatusTooManyRequests, "broker_rate_limited"},
	} {
		checkStatus.Store(tc.status)
		sctx, scancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		var gotFault string
		err := cli.RunStream(sctx, func(ev StreamEvent) {
			if ev.Fault != "" && gotFault == "" {
				gotFault = ev.Fault
				scancel()
			}
		})
		scancel()
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("RunStream status %d unexpected err: %v", tc.status, err)
		}
		if gotFault != tc.wantFault {
			t.Fatalf("RunStream status %d: fault=%q want %q", tc.status, gotFault, tc.wantFault)
		}
	}

	// PermitTracker active Cancel & Drain scoping.
	gen1 := storage.Digest(sha256.Sum256([]byte("g1")))
	gen2 := storage.Digest(sha256.Sum256([]byte("g2")))
	acc1 := storage.Digest(sha256.Sum256([]byte("a1")))
	acc2 := storage.Digest(sha256.Sum256([]byte("a2")))
	var cancel1, cancel2 atomic.Int32
	act1 := cli.tracker.register(gen1, acc1, clk.Now().Add(time.Second), func() { cancel1.Add(1) })
	act2 := cli.tracker.register(gen2, acc2, clk.Now().Add(time.Second), func() { cancel2.Add(1) })
	cli.tracker.recordPermit(act1, "aid-1", true, 100*time.Millisecond)
	cli.tracker.recordPermit(act2, "aid-2", false, 100*time.Millisecond)

	cli.CancelActions(gen1, acc1)
	deadline := time.Now().Add(time.Second)
	for cancel1.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if cancel1.Load() != 1 || cancel2.Load() != 0 {
		t.Fatalf("scoped CancelActions: cancel1=%d cancel2=%d", cancel1.Load(), cancel2.Load())
	}
	rep := cli.DrainActions(context.Background(), gen1, acc1)
	if rep.Uncertain != 1 || len(rep.ActionIDs) != 1 || rep.ActionIDs[0] != "aid-1" {
		t.Fatalf("active Drain timeout report: %+v", rep)
	}
	cli.tracker.resolve(act1, "aid-1", true, clk.Now())
	cli.tracker.resolve(act2, "aid-2", false, clk.Now())
	if rep2 := cli.DrainActions(context.Background(), gen1, acc1); rep2.HandedOff != 1 {
		t.Fatalf("expected retained handed_off=1 for gen1: %+v", rep2)
	}
	if repOther := cli.DrainActions(context.Background(), gen2, acc2); repOther.HandedOff != 0 || repOther.Uncertain != 0 {
		t.Fatalf("expected clean drain for gen2: %+v", repOther)
	}
	if isHATouchingStage(homeassistant.StageQueued) || !isHATouchingStage(homeassistant.StagePostDial) {
		t.Fatalf("isHATouchingStage mismatch")
	}
}
