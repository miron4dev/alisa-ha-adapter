//go:build unix

package broker

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

func TestBrokerClientStreamCheckActionAndPermitIsolation(t *testing.T) {
	env := startE2EBroker(t, nil)
	ctx := context.Background()

	clientCertPath := env.files.dir + "/cli.crt"
	clientKeyPath := env.files.dir + "/cli.key"
	brokerCAPath := env.files.dir + "/srv-ca.crt"
	writePrivateFile(t, clientCertPath, env.files.clientLeaf.certPEM, 0o644)
	writePrivateFile(t, clientKeyPath, env.files.clientLeaf.keyPEM, 0o600)
	writePrivateFile(t, brokerCAPath, env.files.serverCA.pemData, 0o644)

	bCfg := config.Broker{
		URL:            "https://" + env.addr,
		CAFile:         brokerCAPath,
		ClientCertFile: clientCertPath,
		ClientKeyFile:  clientKeyPath,
		Roots:          env.serverCA,
		Certificate:    env.files.clientLeaf.tlsCert,
	}
	client, err := NewClient(bCfg, ClientOptions{
		Now:          env.clk.Now,
		DrainWait:    150 * time.Millisecond,
		PingInterval: 100 * time.Millisecond,
		PongTimeout:  200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.ReloadTLS(); err != nil {
		t.Fatalf("ReloadTLS: %v", err)
	}

	// Before admission: Check fails with ErrBrokerUnauthorized or ErrBrokerUnavailable (TLS alert).
	if _, err := client.Check(ctx); err == nil {
		t.Fatalf("expected Check to fail before client SPKI admission")
	}

	// Admit client & confirm thermostat limits on Broker.
	if err := ControlAdmitClient(env.files.clientLeaf.spkiHex, 0); err != nil {
		t.Fatalf("ControlAdmitClient: %v", err)
	}
	view, err := ControlGetConfirmLimits()
	if err != nil {
		t.Fatalf("ControlGetConfirmLimits: %v", err)
	}
	if _, err := ControlPostConfirmLimits(ConfirmLimitsRequest{LimitsDigest: view.LimitsDigest}); err != nil {
		t.Fatalf("ControlPostConfirmLimits: %v", err)
	}
	env.clk.Advance(2 * time.Minute)

	// Offline Check succeeds with zero HA writes.
	checkSnap, err := client.Check(ctx)
	if err != nil || !checkSnap.Ready || checkSnap.InstallationFP != env.broker.InstallationFP() {
		t.Fatalf("client.Check: snap=%+v err=%v", checkSnap, err)
	}

	// Start RunStream and wait for live confirmed snapshot.
	streamCtx, stopStream := context.WithCancel(ctx)
	confirmedCh := make(chan StreamEvent, 8)
	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		_ = client.RunStream(streamCtx, func(ev StreamEvent) {
			select {
			case confirmedCh <- ev:
			default:
			}
		})
	}()
	t.Cleanup(func() {
		stopStream()
		<-streamDone
	})

	var firstEv StreamEvent
	select {
	case firstEv = <-confirmedCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("client.RunStream did not deliver confirmed snapshot")
	}
	if !firstEv.Confirmed || firstEv.Frame == nil || !firstEv.Frame.Ready {
		t.Fatalf("unexpected first stream event: %+v", firstEv)
	}
	if conn, cred := client.StreamStatus(); !conn || cred != "accepted" {
		t.Fatalf("StreamStatus: conn=%v cred=%q", conn, cred)
	}

	// 1. ExecuteThermostatAction happy path: permit registered inside authorize callback -> HA POST -> DONE.
	env.clk.Advance(time.Minute)
	env.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(
		simulator.ServiceChangesJSON(simulator.ClimateStateJSON("climate.living_thermostat", "heat", defaultClimateAttrs(21.0))),
	))
	mapFP, _ := env.broker.MappingFP("living-thermostat")
	gen := storage.Digest(sha256.Sum256([]byte("gen-1")))
	id := oauth.Identity{Binding: env.broker.InstallationFP(), Generation: gen}
	var authCalls atomic.Int32
	res := client.ExecuteThermostatAction(ctx, id, func(_ context.Context, check func() error) error {
		authCalls.Add(1)
		return check()
	}, "living-thermostat", env.broker.InstallationFP(), mapFP, thermostat.Request{
		Capability: "devices.capabilities.range", Instance: "temperature", Value: json.RawMessage("21"),
	})
	if res.Outcome != homeassistant.OutcomeDone || !res.HandedOff || res.Target != "21" || authCalls.Load() < 3 {
		t.Fatalf("happy ExecuteThermostatAction: res=%+v authCalls=%d", res, authCalls.Load())
	}

	// 2. adapter_storage_invalid propagates storage.ErrInvalid to Adapter while Broker stays Ready!
	env.clk.Advance(time.Minute)
	resAdapterErr := client.ExecuteThermostatAction(ctx, id, func(_ context.Context, _ func() error) error {
		return storage.ErrInvalid
	}, "living-thermostat", env.broker.InstallationFP(), mapFP, thermostat.Request{
		Capability: "devices.capabilities.range", Instance: "temperature", Value: json.RawMessage("22"),
	})
	if !errors.Is(resAdapterErr.Err, storage.ErrInvalid) || resAdapterErr.HandedOff {
		t.Fatalf("expected storage.ErrInvalid and HandedOff=false, got %+v", resAdapterErr)
	}
	if !env.broker.Health().Ready {
		t.Fatalf("Broker must remain healthy after adapter_storage_invalid")
	}

	// 3. broker_storage_invalid degrades Broker without returning storage.ErrInvalid on Adapter!
	env.clk.Advance(time.Minute)
	env.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(
		simulator.ServiceChangesJSON(simulator.ClimateStateJSON("climate.living_thermostat", "heat", defaultClimateAttrs(22.5))),
	))
	env.store.syncFile = func(*os.File) error { return errors.New("broker disk fault") }
	resBrokerErr := client.ExecuteThermostatAction(ctx, id, func(_ context.Context, check func() error) error {
		return check()
	}, "living-thermostat", env.broker.InstallationFP(), mapFP, thermostat.Request{
		Capability: "devices.capabilities.range", Instance: "temperature", Value: json.RawMessage("22.5"),
	})
	if resBrokerErr.Outcome != homeassistant.OutcomeUncertain || resBrokerErr.HandedOff || len(env.sim.Posts()) != 1 || errors.Is(resBrokerErr.Err, storage.ErrInvalid) {
		t.Fatalf("broker_storage_invalid must NOT set storage.ErrInvalid on Adapter: %+v", resBrokerErr)
	}
}

func TestBrokerClientRejectsExcessivePermitTTLAndRetainsOrphanOnDrop(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	clk := newFakeClock(now)
	f := newBrokerTestFiles(t, "", nil, now)

	// Synthetic hostile/buggy Broker WS server for /v1/actions:
	// mode 0: sends permit_request with ttl_ms = 500 (> MaxPermitTTL=100) -> Client MUST reject!
	// mode 1: sends post_write permit_request (with action_id), receives allow=true, then abruptly drops TCP!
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
			raw, _ := jsonv2.Marshal(PermitRequest{
				Type: "permit_request", ActionID: "0123456789abcdef0123456789abcdef",
				Seq: 1, Stage: homeassistant.StagePostWrite, TTLMS: 500,
			})
			_ = conn.Write(r.Context(), websocket.MessageText, raw)
			// Expect client to send cancel or close without allow=true.
			_, _, _ = conn.Read(r.Context())
		default:
			raw, _ := jsonv2.Marshal(PermitRequest{
				Type: "permit_request", ActionID: "fedcba9876543210fedcba9876543210",
				Seq: 1, Stage: homeassistant.StagePostWrite, TTLMS: 100,
			})
			_ = conn.Write(r.Context(), websocket.MessageText, raw)
			_, _, _ = conn.Read(r.Context())
			switch current {
			case drop:
				return
			case duplicate: // Resend the original permit.
			case wrongPermit:
				raw, _ = jsonv2.Marshal(PermitRequest{Type: "permit_request", ActionID: "0123456789abcdef0123456789abcdef", Seq: 2, Stage: homeassistant.StageGDial, TTLMS: 100})
			default:
				result := map[string]any{"type": "action_result", "action_id": "fedcba9876543210fedcba9876543210", "outcome": OutcomeNotSent, "code": "DEVICE_UNREACHABLE", "installation_fp": instFP, "mapping_fp": mapFP, "handed_off": false}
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
		Certificates: []tls.Certificate{f.serverLeaf.tlsCert},
		ClientAuth:   tls.NoClientCert,
	}
	srv.StartTLS()
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(f.serverCA.cert)
	client, err := NewClient(config.Broker{
		URL:         srv.URL,
		Roots:       pool,
		Certificate: f.clientLeaf.tlsCert,
	}, ClientOptions{Now: clk.Now, DrainWait: 50 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	client.mu.Lock()
	client.confirmed = true
	client.latest = &SnapshotFrame{ProtocolVersion: 1, Type: "snapshot", InstallationFP: instFP, Ready: true, Devices: []SnapshotDevice{{ID: "t1", MappingFP: mapFP}}}
	client.mu.Unlock()

	gen := storage.Digest(sha256.Sum256([]byte("gen")))
	id := oauth.Identity{Binding: instFP, Generation: gen}
	req := thermostat.Request{Capability: "devices.capabilities.range", Instance: "temperature", Value: json.RawMessage("21")}

	// Mode 0: ttl_ms=500 rejected without calling authorize!
	mode.Store(0)
	var authCalled atomic.Bool
	r0 := client.ExecuteThermostatAction(context.Background(), id, func(_ context.Context, check func() error) error {
		authCalled.Store(true)
		return check()
	}, "t1", instFP, mapFP, req)
	if authCalled.Load() || r0.HandedOff || r0.Outcome != homeassistant.OutcomeNotSent {
		t.Fatalf("ttl_ms > MaxPermitTTL must be rejected before authorize: called=%v res=%+v", authCalled.Load(), r0)
	}

	// Mode 1: Drop after post_write -> OutcomeUncertain + HandedOff=true + orphaned permit retained with early action_id!
	mode.Store(drop)
	r1 := client.ExecuteThermostatAction(context.Background(), id, func(_ context.Context, check func() error) error {
		return check()
	}, "t1", instFP, mapFP, req)
	if r1.Outcome != homeassistant.OutcomeUncertain || !r1.HandedOff {
		t.Fatalf("dropped post_write must return OutcomeUncertain + HandedOff=true: %+v", r1)
	}
	// Verify ADR-0007 §5.3 item 4 retention rule on permitTracker!
	// 1. Immediately after drop: Drain reports Uncertain=1 with preserved action_id.
	rep := client.DrainActions(context.Background(), storage.Digest{}, storage.Digest{})
	if rep.Uncertain != 1 || len(rep.ActionIDs) != 1 || rep.ActionIDs[0] != "fedcba9876543210fedcba9876543210" {
		t.Fatalf("expected retained orphan with early action_id: %+v", rep)
	}
	// 2. Broker frame received BEFORE budget expires (1500ms) MUST NOT clear the orphan!
	clk.Advance(500 * time.Millisecond)
	client.OnBrokerFrameForTest(clk.Now())
	clk.Advance(500 * time.Millisecond)
	if rep2 := client.DrainActions(context.Background(), storage.Digest{}, storage.Digest{}); rep2.Uncertain != 1 {
		t.Fatalf("snapshot before budget expiry prematurely cleared orphan: %+v", rep2)
	}
	// 3. Advance past action budget WITHOUT any Broker frame (Broker paused/silent) -> STILL retained!
	clk.Advance(5 * time.Second)
	if rep3 := client.DrainActions(context.Background(), storage.Digest{}, storage.Digest{}); rep3.Uncertain != 1 {
		t.Fatalf("paused Broker must NOT clear orphan: %+v", rep3)
	}
	// 4. First Broker frame AFTER budget expiry arms clearAt = now + permitTTL (100ms):
	//    At +50ms STILL retained; at +100ms CLEARED!
	client.OnBrokerFrameForTest(clk.Now())
	clk.Advance(50 * time.Millisecond)
	if rep4 := client.DrainActions(context.Background(), storage.Digest{}, storage.Digest{}); rep4.Uncertain != 1 {
		t.Fatalf("orphan cleared before permitTTL after post-budget Broker frame: %+v", rep4)
	}
	clk.Advance(60 * time.Millisecond)
	if rep5 := client.DrainActions(context.Background(), storage.Digest{}, storage.Digest{}); rep5.Uncertain != 0 || rep5.HandedOff != 0 {
		t.Fatalf("expected orphan cleared after permitTTL post-budget Broker frame: %+v", rep5)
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
		{"wrong mapping", wrongMapping}, {"wrong installation", wrongInstallation},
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
			client.OnBrokerFrameForTest(clk.Now())
			clk.Advance(time.Second)
		})
	}
}

func TestBrokerClientEdgeCasesCancelDrainAndTLS(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	clk := newFakeClock(now)
	f := newBrokerTestFiles(t, "", nil, now)

	// Invalid NewClient inputs.
	if _, err := NewClient(config.Broker{URL: "http://bad"}, ClientOptions{}); err == nil {
		t.Fatalf("expected error on non-HTTPS broker URL")
	}
	if _, err := NewClient(config.Broker{URL: "https://127.0.0.1:8443"}, ClientOptions{}); err == nil {
		t.Fatalf("expected error on nil Roots")
	}

	// Verify server cert without serverAuth EKU is rejected by Client.tlsConfig().VerifyConnection!
	pool := x509.NewCertPool()
	pool.AddCert(f.clientCA.cert)
	badSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	badSrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{f.clientLeaf.tlsCert}, // has clientAuth only, NO serverAuth!
	}
	badSrv.StartTLS()
	defer badSrv.Close()

	badCli, err := NewClient(config.Broker{
		URL:         badSrv.URL,
		Roots:       pool,
		Certificate: f.clientLeaf.tlsCert,
	}, ClientOptions{Now: clk.Now})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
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
	badCli.ReplaceApprovals(&SnapshotFrame{Devices: []SnapshotDevice{{ID: "t1", Thermostat: &ThermostatView{}}}})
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

	// HTTP 401 / 500 / redirect on /v1/check.
	srvPool := x509.NewCertPool()
	srvPool.AddCert(f.serverCA.cert)
	var checkStatus atomic.Int32
	checkSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := int(checkStatus.Load())
		if st == http.StatusFound {
			w.Header().Set("Location", "https://example.invalid/")
		}
		w.WriteHeader(st)
	}))
	checkSrv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{f.serverLeaf.tlsCert}}
	checkSrv.StartTLS()
	defer checkSrv.Close()

	cli, err := NewClient(config.Broker{URL: checkSrv.URL, Roots: srvPool, Certificate: f.clientLeaf.tlsCert}, ClientOptions{
		Now: clk.Now, DrainWait: 40 * time.Millisecond, PingInterval: 50 * time.Millisecond, PongTimeout: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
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
	// RunStream handles 401/409/429 with exact fault classifications and stops cleanly on context cancel.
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

	// PermitTracker active Cancel & Drain scoping (by generation and access digest) + still-active uncertain timeout!
	gen1 := storage.Digest(sha256.Sum256([]byte("g1")))
	gen2 := storage.Digest(sha256.Sum256([]byte("g2")))
	acc1 := storage.Digest(sha256.Sum256([]byte("a1")))
	acc2 := storage.Digest(sha256.Sum256([]byte("a2")))
	var cancel1, cancel2 atomic.Int32
	act1 := cli.tracker.register(gen1, acc1, clk.Now().Add(time.Second), func() { cancel1.Add(1) })
	act2 := cli.tracker.register(gen2, acc2, clk.Now().Add(time.Second), func() { cancel2.Add(1) })
	cli.tracker.recordPermit(act1, "aid-1", true, 100*time.Millisecond)
	cli.tracker.recordPermit(act2, "aid-2", false, 100*time.Millisecond)

	// CancelActions scoped to (gen1, acc1) only cancels act1, leaving act2 untouched!
	cli.CancelActions(gen1, acc1)
	deadline := time.Now().Add(time.Second)
	for cancel1.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if cancel1.Load() != 1 || cancel2.Load() != 0 {
		t.Fatalf("scoped CancelActions: cancel1=%d cancel2=%d", cancel1.Load(), cancel2.Load())
	}
	// Drain on still-active act1 times out after DrainWait and reports Uncertain=1!
	rep := cli.DrainActions(context.Background(), gen1, acc1)
	if rep.Uncertain != 1 || len(rep.ActionIDs) != 1 || rep.ActionIDs[0] != "aid-1" {
		t.Fatalf("active Drain timeout report: %+v", rep)
	}
	// Clean up act1 & act2.
	cli.tracker.resolve(act1, "aid-1", true, clk.Now())
	cli.tracker.resolve(act2, "aid-2", false, clk.Now())
	if rep2 := cli.DrainActions(context.Background(), gen1, acc1); rep2.HandedOff != 1 {
		t.Fatalf("expected retained handed_off=1 for gen1: %+v", rep2)
	}
	if repOther := cli.DrainActions(context.Background(), gen2, acc2); repOther.HandedOff != 0 || repOther.Uncertain != 0 {
		t.Fatalf("expected clean drain for gen2: %+v", repOther)
	}
	// Verify wireToOutcome & isHATouchingStage branches.
	if wireToOutcome(OutcomeRejected) != homeassistant.OutcomeRejected || isHATouchingStage(homeassistant.StageQueued) || !isHATouchingStage(homeassistant.StagePostDial) {
		t.Fatalf("wire helper mismatch")
	}
}
