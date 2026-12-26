//go:build unix

package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/broker"
	"github.com/miron4dev/alisa-ha-adapter/internal/brokerclient"
	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
	"github.com/miron4dev/alisa-ha-adapter/internal/yandex"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

type atomicClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *atomicClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *atomicClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type brokerStack struct {
	adp              *adapter
	sim              *simulator.Controlled
	live             *simulator.LiveSession
	clk              *atomicClock
	broker           *broker.Broker
	brokerStore      *broker.Store
	brokerCfg        *broker.Config
	brokerCfgPath    string
	brokerStop       func()
	adapterCfg       *config.Config
	adapterCfgPath   string
	adapterPubAddr   string
	adapterStop      func()
	adapterPubCA     *x509.CertPool
	brokerClientSPKI string
	brokerRuntime    string
	adapterRuntime   string
}

func startBrokerAndAdapterStack(t *testing.T, admitClient bool) *brokerStack {
	t.Helper()
	sim := simulator.NewControlled("broker-e2e-ha-token")
	t.Cleanup(sim.Close)
	sim.SetDefault(http.MethodGet, "/api/config", simulator.JSONResponse(simulator.ConfigUnitJSON("°C")))
	live := sim.AddLiveSession(simulator.CompactAddFrame(map[string]map[string]any{
		"sensor.living_temp": {
			"s": "21.5",
			"a": map[string]any{"unit_of_measurement": "°C", "device_class": "temperature"},
		},
		"sensor.living_humidity": {
			"s": "45",
			"a": map[string]any{"unit_of_measurement": "%", "device_class": "humidity"},
		},
		"climate.living_thermostat": {
			"s": "heat",
			"a": map[string]any{
				"temperature":        20.0,
				"min_temp":           16.0,
				"max_temp":           24.0,
				"target_temp_step":   0.5,
				"supported_features": 1,
				"hvac_modes":         []string{"off", "heat"},
			},
		},
	}))

	dir := t.TempDir()
	now := time.Now().Truncate(time.Second)
	clk := &atomicClock{now: now}

	// Create PKI: public CA for Adapter HTTPS, internal CA for Broker mTLS.
	mkCA := func(cn string) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
			KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		cert, _ := x509.ParseCertificate(der)
		return cert, k, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	mkLeaf := func(ca *x509.Certificate, caKey *ecdsa.PrivateKey, serial int64, ekus []x509.ExtKeyUsage, dns []string) ([]byte, []byte, string) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "leaf"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: ekus,
			DNSNames: dns, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, caKey)
		parsed, _ := x509.ParseCertificate(der)
		cPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		kDER, _ := x509.MarshalECPrivateKey(k)
		kPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER})
		spki := broker.SPKIDigest(parsed)
		return cPEM, kPEM, hex.EncodeToString(spki[:])
	}

	pubCA, pubCAKey, pubCAPEM := mkCA("adapter-public-ca")
	mtlsCA, mtlsCAKey, mtlsCAPEM := mkCA("internal-mtls-ca")
	pubCert, pubKey, _ := mkLeaf(pubCA, pubCAKey, 10, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, []string{"localhost"})
	brkCert, brkKey, _ := mkLeaf(mtlsCA, mtlsCAKey, 20, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, []string{"localhost", "broker.local"})
	cliCert, cliKey, cliSPKI := mkLeaf(mtlsCA, mtlsCAKey, 30, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, []string{"adapter.broker.local"})

	mkdir700 := func(p string) {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(p, 0o700)
	}
	wfile := func(p string, b []byte, m os.FileMode) {
		_ = os.WriteFile(p, b, m)
		_ = os.Chmod(p, m)
	}

	bState := filepath.Join(dir, "b-state")
	bInst := filepath.Join(dir, "b-inst")
	aState := filepath.Join(dir, "a-state")
	aInst := filepath.Join(dir, "a-inst")
	for _, p := range []string{bState, bInst, aState, aInst} {
		mkdir700(p)
	}
	bRun, err := os.MkdirTemp("/tmp", "ahb-e2e-b-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(bRun) })
	mkdir700(bRun)
	aRun, err := os.MkdirTemp("/tmp", "ahb-e2e-a-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(aRun) })
	mkdir700(aRun)
	t.Setenv("ALISA_HA_BROKER_RUNTIME_DIR", bRun)
	t.Setenv("ALISA_HA_RUNTIME_DIR", aRun)

	haCAPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sim.Server.Certificate().Raw})
	wfile(filepath.Join(dir, "ha-ca.crt"), haCAPEM, 0o644)
	wfile(filepath.Join(dir, "ha.token"), []byte("broker-e2e-ha-token\n"), 0o600)
	wfile(filepath.Join(dir, "mtls-ca.crt"), mtlsCAPEM, 0o644)
	wfile(filepath.Join(dir, "brk.crt"), append(brkCert, mtlsCAPEM...), 0o644)
	wfile(filepath.Join(dir, "brk.key"), brkKey, 0o600)
	wfile(filepath.Join(dir, "cli.crt"), cliCert, 0o644)
	wfile(filepath.Join(dir, "cli.key"), cliKey, 0o600)
	wfile(filepath.Join(dir, "pub.crt"), append(pubCert, pubCAPEM...), 0o644)
	wfile(filepath.Join(dir, "pub.key"), pubKey, 0o600)
	wfile(filepath.Join(dir, "notify.token"), []byte("adapter-notify-token\n"), 0o600)
	wfile(filepath.Join(dir, "oauth.secret"), []byte("adapter-oauth-secret\n"), 0o600)

	// Start Broker on an ephemeral TCP port.
	bTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bAddr := bTCP.Addr().String()

	bCfgYAML := fmt.Sprintf(`listen: %q
tls:
  cert_file: %q
  key_file: %q
client_ca_file: %q
allowed_client_dns: "adapter.broker.local"
state_dir: %q
installation_dir: %q
home_assistant:
  url: %q
  installation_id: "home-e2e-A"
  token_file: %q
  ca_file: %q
devices:
  - id: "living-climate"
    type: "sensor.climate"
    name: "Living Climate"
    room: "Living Room"
    properties:
      temperature:
        primary:
          entity: "sensor.living_temp"
      humidity:
        primary:
          entity: "sensor.living_humidity"
  - id: "living-thermostat"
    type: "thermostat"
    name: "Living Thermostat"
    room: "Living Room"
    entity: "climate.living_thermostat"
    min: 16
    max: 24
    step: 0.5
`, bAddr, filepath.Join(dir, "brk.crt"), filepath.Join(dir, "brk.key"), filepath.Join(dir, "mtls-ca.crt"),
		bState, bInst, sim.URL(), filepath.Join(dir, "ha.token"), filepath.Join(dir, "ha-ca.crt"))
	bCfgPath := filepath.Join(dir, "broker.yaml")
	wfile(bCfgPath, []byte(bCfgYAML), 0o644)

	bCfg, err := broker.LoadConfig(bCfgPath)
	if err != nil {
		t.Fatalf("broker.LoadConfig: %v", err)
	}
	bReg, err := device.Compile(bCfg.Devices)
	if err != nil {
		t.Fatalf("broker Compile: %v", err)
	}
	if err := broker.InitStore(bCfg, bReg); err != nil {
		t.Fatalf("broker.InitStore: %v", err)
	}
	if admitClient {
		if err := broker.OfflineAdmitClient(bCfg, cliSPKI, 0, now); err != nil {
			t.Fatalf("OfflineAdmitClient: %v", err)
		}
	}
	bStore, err := broker.OpenStore(bCfg)
	if err != nil {
		t.Fatalf("broker.OpenStore: %v", err)
	}
	bSnap, err := bStore.ReconcileConfig(context.Background(), bCfg, bReg, now)
	if err != nil {
		t.Fatalf("broker.ReconcileConfig: %v", err)
	}
	bHA, err := homeassistant.New(bCfg.HomeAssistant.HomeAssistant(), bReg)
	if err != nil {
		t.Fatalf("homeassistant.New: %v", err)
	}
	brk, err := broker.New(bCfg, bReg, bHA, bStore, bSnap, broker.Options{
		Now:                clk.Now,
		OperatorLog:        io.Discard,
		AuditLog:           io.Discard,
		StreamPingInterval: 100 * time.Millisecond,
		StreamPongTimeout:  200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("broker.New: %v", err)
	}
	bCtrlDir, err := broker.LockControl()
	if err != nil {
		t.Fatalf("broker.LockControl: %v", err)
	}
	bCtrlLn, err := bCtrlDir.Listen(context.Background())
	if err != nil {
		t.Fatalf("bCtrlDir.Listen: %v", err)
	}
	bCtx, bCancel := context.WithCancel(context.Background())
	bDone := make(chan struct{})
	go func() {
		defer close(bDone)
		_ = brk.ServeListeners(bCtx, brk.WrapListener(bTCP), bCtrlLn)
	}()
	var bStopOnce sync.Once
	stopBroker := func() {
		bStopOnce.Do(func() {
			bCancel()
			<-bDone
			_ = bCtrlLn.Close()
			_ = bCtrlDir.Close()
			bStore.Close()
		})
	}
	t.Cleanup(stopBroker)

	// Wait for Broker HA monitor to become ready and confirm thermostat limits.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !brk.Health().Ready {
		time.Sleep(15 * time.Millisecond)
	}
	if !brk.Health().Ready {
		t.Fatalf("Broker not ready: %+v", brk.Health())
	}
	view, err := broker.ControlGetConfirmLimits()
	if err != nil {
		t.Fatalf("ControlGetConfirmLimits: %v", err)
	}
	if _, err := broker.ControlPostConfirmLimits(broker.ConfirmLimitsRequest{LimitsDigest: view.LimitsDigest}); err != nil {
		t.Fatalf("ControlPostConfirmLimits: %v", err)
	}
	clk.Advance(2 * time.Minute)

	// Now build and start Adapter in Broker mode!
	aTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	aAddr := aTCP.Addr().String()
	aCfgYAML := fmt.Sprintf(`listen: %q
tls:
  cert_file: %q
  key_file: %q
state_dir: %q
installation_dir: %q
broker:
  url: %q
  ca_file: %q
  client_cert_file: %q
  client_key_file: %q
yandex:
  skill_id: "skill-e2e"
  notify_token_file: %q
  oauth_client_id: "client-e2e"
  oauth_client_secret_file: %q
devices:
  - id: "living-climate"
    type: "sensor.climate"
    name: "Living Climate"
    room: "Living Room"
    properties:
      - "temperature"
      - "humidity"
  - id: "living-thermostat"
    type: "thermostat"
    name: "Living Thermostat"
    room: "Living Room"
`, aAddr, filepath.Join(dir, "pub.crt"), filepath.Join(dir, "pub.key"), aState, aInst,
		"https://"+bAddr, filepath.Join(dir, "mtls-ca.crt"), filepath.Join(dir, "cli.crt"), filepath.Join(dir, "cli.key"),
		filepath.Join(dir, "notify.token"), filepath.Join(dir, "oauth.secret"))
	aCfgPath := filepath.Join(dir, "adapter.yaml")
	wfile(aCfgPath, []byte(aCfgYAML), 0o644)

	aCfg, err := config.Load(aCfgPath)
	if err != nil {
		t.Fatalf("adapter config.Load: %v", err)
	}
	if err := storage.Init(aCfg); err != nil {
		t.Fatalf("adapter storage.Init: %v", err)
	}
	aReg, err := device.CompileLogical(aCfg.Devices)
	if err != nil {
		t.Fatalf("CompileLogical: %v", err)
	}
	aStore, err := storage.Open(aCfg)
	if err != nil {
		t.Fatalf("adapter storage.Open: %v", err)
	}
	aBC, err := brokerclient.New(aCfg.Broker, brokerclient.ClientOptions{
		Now:          clk.Now,
		DrainWait:    150 * time.Millisecond,
		PingInterval: 100 * time.Millisecond,
		PongTimeout:  200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("brokerclient.New: %v", err)
	}
	aCtrlDir, err := lockControl()
	if err != nil {
		t.Fatalf("adapter lockControl: %v", err)
	}
	aCtrlLn, err := aCtrlDir.listen(context.Background())
	if err != nil {
		t.Fatalf("adapter ctrl listen: %v", err)
	}
	adp := &adapter{cfg: aCfg, reg: aReg, broker: aBC, brokerState: newBrokerRuntimeState(), store: aStore}
	adp.initBackend()
	if err := adp.restore(context.Background(), aCfg); err != nil {
		t.Fatalf("adapter restore: %v", err)
	}
	aCtx, aCancel := context.WithCancel(context.Background())
	aDone := make(chan struct{})
	go func() {
		defer close(aDone)
		_ = adp.run(aCtx, aCfg, aTCP, aCtrlLn, io.Discard, 5*time.Second)
	}()
	var aStopOnce sync.Once
	stopAdapter := func() {
		aStopOnce.Do(func() {
			aCancel()
			<-aDone
			_ = aCtrlLn.Close()
			_ = aCtrlDir.Close()
			aStore.Close()
		})
	}
	t.Cleanup(stopAdapter)

	pubPool := x509.NewCertPool()
	pubPool.AddCert(pubCA)

	return &brokerStack{
		adp:              adp,
		sim:              sim,
		live:             live,
		clk:              clk,
		broker:           brk,
		brokerStore:      bStore,
		brokerCfg:        bCfg,
		brokerCfgPath:    bCfgPath,
		brokerStop:       stopBroker,
		adapterCfg:       aCfg,
		adapterCfgPath:   aCfgPath,
		adapterPubAddr:   aAddr,
		adapterStop:      stopAdapter,
		adapterPubCA:     pubPool,
		brokerClientSPKI: cliSPKI,
		brokerRuntime:    bRun,
		adapterRuntime:   aRun,
	}
}

func (s *brokerStack) publicClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{RootCAs: s.adapterPubCA, ServerName: "localhost", MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (s *brokerStack) link(t *testing.T) (access, refresh string) {
	t.Helper()
	pin, err := requestChallenge()
	if err != nil {
		t.Fatalf("requestChallenge: %v", err)
	}
	hc := s.publicClient()
	authURL := "https://" + s.adapterPubAddr + "/oauth/authorize?client_id=client-e2e&response_type=code&redirect_uri=" + url.QueryEscape("https://social.yandex.net/broker/redirect")
	resp, err := hc.Get(authURL)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /oauth/authorize: resp=%v err=%v", resp, err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_, after, ok := strings.Cut(string(bodyBytes), `name="csrf" value="`)
	if !ok {
		t.Fatalf("missing csrf")
	}
	csrf, _, _ := strings.Cut(after, `"`)
	form := url.Values{"csrf": {csrf}, "code": {string(pin)}}
	postReq, _ := http.NewRequest(http.MethodPost, "https://"+s.adapterPubAddr+"/oauth/authorize", strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range resp.Cookies() {
		postReq.AddCookie(c)
	}
	postResp, err := hc.Do(postReq)
	if err != nil || postResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /oauth/authorize: resp=%v err=%v", postResp, err)
	}
	_ = postResp.Body.Close()
	loc, _ := url.Parse(postResp.Header.Get("Location"))
	code := loc.Query().Get("code")

	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://social.yandex.net/broker/redirect"},
		"client_id":     {"client-e2e"},
		"client_secret": {"adapter-oauth-secret"},
	}
	tokResp, err := hc.Post("https://"+s.adapterPubAddr+"/oauth/token", "application/x-www-form-urlencoded", strings.NewReader(tokForm.Encode()))
	if err != nil || tokResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /oauth/token: resp=%v err=%v", tokResp, err)
	}
	defer func() { _ = tokResp.Body.Close() }()
	var tok struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
	}
	if err := json.NewDecoder(tokResp.Body).Decode(&tok); err != nil {
		t.Fatalf("decode token: %v", err)
	}
	return tok.Access, tok.Refresh
}

func (s *brokerStack) waitAdapterReady(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var buf bytes.Buffer
		if ok, err := Health(&buf); err == nil && ok {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	var buf bytes.Buffer
	_, _ = Health(&buf)
	t.Fatalf("Adapter never became ready: %s", buf.String())
}

func TestBrokerModeEndToEndHappyPathUnconfirmedAndB30RevokeExit3(t *testing.T) {
	// 1. Start stack with Broker client NOT yet admitted -> Adapter is unconfirmed!
	s := startBrokerAndAdapterStack(t, false)
	// Give adapter a brief moment to start control socket.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var buf bytes.Buffer
		if _, err := Health(&buf); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	// While unconfirmed, POST /link MUST be refused (503)!
	if _, err := requestChallenge(); err == nil {
		t.Fatalf("POST /link must be refused while Broker installation_fp is unconfirmed")
	}

	// 2. Admit Adapter SPKI on Broker -> Adapter confirms installation_fp and becomes Ready!
	if err := broker.ControlAdmitClient(s.brokerClientSPKI, 0); err != nil {
		t.Fatalf("admit client: %v", err)
	}
	s.clk.Advance(2 * time.Minute)
	s.waitAdapterReady(t)

	// 3. Link household, run discovery, query, and thermostat action!
	access, _ := s.link(t)
	hc := s.publicClient()

	// Discovery returns both devices with Broker's narrowed thermostat range.
	discReq, _ := http.NewRequest(http.MethodGet, "https://"+s.adapterPubAddr+"/v1.0/user/devices", http.NoBody)
	discReq.Header.Set("Authorization", "Bearer "+access)
	discReq.Header.Set("X-Request-Id", "req-disc-1")
	discResp, err := hc.Do(discReq)
	if err != nil || discResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1.0/user/devices: resp=%v err=%v", discResp, err)
	}
	discBody, _ := io.ReadAll(discResp.Body)
	_ = discResp.Body.Close()
	if !strings.Contains(string(discBody), `"living-thermostat"`) || !strings.Contains(string(discBody), `"living-climate"`) {
		t.Fatalf("unexpected discovery body: %s", string(discBody))
	}

	// Query returns live readings from Broker snapshot.
	qReq, _ := http.NewRequest(http.MethodPost, "https://"+s.adapterPubAddr+"/v1.0/user/devices/query", strings.NewReader(`{"devices":[{"id":"living-climate"},{"id":"living-thermostat"},{"id":"unknown"}]}`))
	qReq.Header.Set("Authorization", "Bearer "+access)
	qReq.Header.Set("X-Request-Id", "req-query-1")
	qReq.Header.Set("Content-Type", "application/json")
	qResp, err := hc.Do(qReq)
	if err != nil || qResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1.0/user/devices/query: resp=%v err=%v", qResp, err)
	}
	qBody, _ := io.ReadAll(qResp.Body)
	_ = qResp.Body.Close()
	if !strings.Contains(string(qBody), "21.5") || !strings.Contains(string(qBody), `"DEVICE_NOT_FOUND"`) {
		t.Fatalf("unexpected query body: %s", string(qBody))
	}

	// Action executes through Broker interactive permit handoff -> 1 HA POST -> DONE!
	s.clk.Advance(time.Minute)
	s.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(
		simulator.ServiceChangesJSON(simulator.ClimateStateJSON("climate.living_thermostat", "heat", map[string]any{
			"temperature": 21.0, "min_temp": 16.0, "max_temp": 24.0, "target_temp_step": 0.5,
			"supported_features": 1, "hvac_modes": []string{"off", "heat"},
		})),
	))
	actPayload := `{"payload":{"devices":[{"id":"living-thermostat","capabilities":[{"type":"devices.capabilities.range","state":{"instance":"temperature","value":21}}]}]}}`
	doAction := func(reqID string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, "https://"+s.adapterPubAddr+"/v1.0/user/devices/action", strings.NewReader(actPayload))
		req.Header.Set("Authorization", "Bearer "+access)
		req.Header.Set("X-Request-Id", reqID)
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("POST /v1.0/user/devices/action: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(b)
	}
	status, body := doAction("req-act-1")
	if status != http.StatusOK || !strings.Contains(body, `"DONE"`) || len(s.sim.Posts()) != 1 {
		t.Fatalf("action 1: status=%d posts=%d body=%s", status, len(s.sim.Posts()), body)
	}
	// Cached replay returns DONE with 0 extra HA POSTs.
	status2, body2 := doAction("req-act-1")
	if status2 != http.StatusOK || !strings.Contains(body2, `"DONE"`) || len(s.sim.Posts()) != 1 {
		t.Fatalf("action replay: status=%d posts=%d body=%s", status2, len(s.sim.Posts()), body2)
	}

	// 4. B30 Revoke while HA POST is held in-flight -> handed_off_in_flight == 1 -> HTTP 200 + CLI exit code 3!
	s.clk.Advance(time.Minute)
	heldPost := s.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")
	actDone := make(chan struct{})
	go func() {
		defer close(actDone)
		req, _ := http.NewRequest(http.MethodPost, "https://"+s.adapterPubAddr+"/v1.0/user/devices/action",
			strings.NewReader(`{"payload":{"devices":[{"id":"living-thermostat","capabilities":[{"type":"devices.capabilities.range","state":{"instance":"temperature","value":22}}]}]}}`))
		req.Header.Set("Authorization", "Bearer "+access)
		req.Header.Set("X-Request-Id", "req-act-held")
		req.Header.Set("Content-Type", "application/json")
		if resp, rerr := hc.Do(req); rerr == nil {
			_ = resp.Body.Close()
		}
	}()
	var held *simulator.HeldRequest
	select {
	case held = <-heldPost:
	case <-time.After(3 * time.Second):
		t.Fatalf("expected held HA POST")
	}
	// Release HA POST right after triggering Revoke so Broker responds with action_result{handed_off: true}!
	go func() {
		time.Sleep(25 * time.Millisecond)
		held.Respond(simulator.JSONResponse(simulator.ServiceChangesJSON(simulator.ClimateStateJSON("climate.living_thermostat", "heat", map[string]any{
			"temperature": 22.0, "min_temp": 16.0, "max_temp": 24.0, "target_temp_step": 0.5,
			"supported_features": 1, "hvac_modes": []string{"off", "heat"},
		}))))
	}()
	revRep, revCode, err := RevokeWithReport()
	if err != nil || revCode != 3 || !revRep.Revoked || (revRep.HandedOff == 0 && revRep.Uncertain == 0) {
		t.Fatalf("B30 revoke during handed-off HA POST must exit 3: rep=%+v code=%d err=%v", revRep, revCode, err)
	}
	<-actDone
	// Repeating revoke immediately MUST continue returning exit code 3 (not false 204)!
	revRep2, revCode2, err := RevokeWithReport()
	if err != nil || revCode2 != 3 || (revRep2.HandedOff == 0 && revRep2.Uncertain == 0) {
		t.Fatalf("repeated revoke must keep reporting nonzero count (exit 3): rep=%+v code=%d err=%v", revRep2, revCode2, err)
	}
}

func TestBrokerModeB28InstallationChangeAndB29MappingChange(t *testing.T) {
	s := startBrokerAndAdapterStack(t, true)
	s.waitAdapterReady(t)

	// Link and run one action so we have both an active grant and a cached Request.
	access, _ := s.link(t)
	hc := s.publicClient()
	s.clk.Advance(time.Minute)
	s.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(
		simulator.ServiceChangesJSON(simulator.ClimateStateJSON("climate.living_thermostat", "heat", map[string]any{
			"temperature": 21.0, "min_temp": 16.0, "max_temp": 24.0, "target_temp_step": 0.5,
			"supported_features": 1, "hvac_modes": []string{"off", "heat"},
		})),
	))
	actPayload := `{"payload":{"devices":[{"id":"living-thermostat","capabilities":[{"type":"devices.capabilities.range","state":{"instance":"temperature","value":21}}]}]}}`
	req1, _ := http.NewRequest(http.MethodPost, "https://"+s.adapterPubAddr+"/v1.0/user/devices/action", strings.NewReader(actPayload))
	req1.Header.Set("Authorization", "Bearer "+access)
	req1.Header.Set("X-Request-Id", "req-b29-1")
	req1.Header.Set("Content-Type", "application/json")
	resp1, err := hc.Do(req1)
	if err != nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("action before B29: resp=%v err=%v", resp1, err)
	}
	_ = resp1.Body.Close()

	// Stop Broker -> Adapter becomes unconfirmed -> discovery MUST return 503 and cached action replay MUST NOT return DONE!
	s.brokerStop()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var buf bytes.Buffer
		if ok, _ := Health(&buf); !ok {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	dReq, _ := http.NewRequest(http.MethodGet, "https://"+s.adapterPubAddr+"/v1.0/user/devices", http.NoBody)
	dReq.Header.Set("Authorization", "Bearer "+access)
	dReq.Header.Set("X-Request-Id", "req-unconf-disc")
	dResp, err := hc.Do(dReq)
	if err != nil || dResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("discovery while unconfirmed must return 503: resp=%v err=%v", dResp, err)
	}
	_ = dResp.Body.Close()
	aReqUnconf, _ := http.NewRequest(http.MethodPost, "https://"+s.adapterPubAddr+"/v1.0/user/devices/action", strings.NewReader(actPayload))
	aReqUnconf.Header.Set("Authorization", "Bearer "+access)
	aReqUnconf.Header.Set("X-Request-Id", "req-b29-1")
	aReqUnconf.Header.Set("Content-Type", "application/json")
	aRespUnconf, err := hc.Do(aReqUnconf)
	if err != nil || aRespUnconf.StatusCode != http.StatusOK {
		t.Fatalf("action while unconfirmed: resp=%v err=%v", aRespUnconf, err)
	}
	unconfBody, _ := io.ReadAll(aRespUnconf.Body)
	_ = aRespUnconf.Body.Close()
	if strings.Contains(string(unconfBody), `"DONE"`) || !strings.Contains(string(unconfBody), `"DEVICE_UNREACHABLE"`) {
		t.Fatalf("cached replay must return DEVICE_UNREACHABLE while unconfirmed: %s", string(unconfBody))
	}

	// B28: Perform offline A -> B -> A HA installation switch on Broker (so ha_generation increments 1 -> 2 -> 3),
	// then restart Broker on the same address -> Adapter MUST durably revoke the old grant (401)!
	cfgB := *s.brokerCfg
	cfgB.HomeAssistant.InstallationID = "home-e2e-B"
	bReg, err := device.Compile(s.brokerCfg.Devices)
	if err != nil {
		t.Fatal(err)
	}
	st2, err := broker.OpenStore(s.brokerCfg)
	if err != nil {
		t.Fatalf("reopen broker store: %v", err)
	}
	if _, err := st2.ReconcileConfig(context.Background(), &cfgB, bReg, s.clk.Now()); err != nil {
		t.Fatalf("reconcile B: %v", err)
	}
	snapA2, err := st2.ReconcileConfig(context.Background(), s.brokerCfg, bReg, s.clk.Now())
	if err != nil {
		t.Fatalf("reconcile back to A: %v", err)
	}
	if snapA2.Data.HAGeneration != 3 {
		t.Fatalf("expected HAGeneration=3 after A->B->A, got %d", snapA2.Data.HAGeneration)
	}
	// Restart Broker on the exact same TCP port.
	bHA2, err := homeassistant.New(s.brokerCfg.HomeAssistant.HomeAssistant(), bReg)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.sim.AddLiveSession(simulator.CompactAddFrame(map[string]map[string]any{
		"sensor.living_temp":     {"s": "21.5", "a": map[string]any{"unit_of_measurement": "°C", "device_class": "temperature"}},
		"sensor.living_humidity": {"s": "45", "a": map[string]any{"unit_of_measurement": "%", "device_class": "humidity"}},
		"climate.living_thermostat": {
			"s": "heat",
			"a": map[string]any{
				"temperature": 20.0, "min_temp": 16.0, "max_temp": 24.0, "target_temp_step": 0.5,
				"supported_features": 1, "hvac_modes": []string{"off", "heat"},
			},
		},
	}))
	brk2, err := broker.New(s.brokerCfg, bReg, bHA2, st2, snapA2, broker.Options{
		Now: s.clk.Now, OperatorLog: io.Discard, AuditLog: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	bTCP2, err := net.Listen("tcp", s.brokerCfg.Listen)
	if err != nil {
		t.Fatal(err)
	}
	bCtrlDir2, err := broker.LockControl()
	if err != nil {
		t.Fatal(err)
	}
	bCtrlLn2, err := bCtrlDir2.Listen(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	bCtx2, bCancel2 := context.WithCancel(context.Background())
	bDone2 := make(chan struct{})
	go func() {
		defer close(bDone2)
		_ = brk2.ServeListeners(bCtx2, brk2.WrapListener(bTCP2), bCtrlLn2)
	}()
	t.Cleanup(func() {
		bCancel2()
		<-bDone2
		_ = bCtrlLn2.Close()
		_ = bCtrlDir2.Close()
		st2.Close()
	})

	deadline = time.Now().Add(time.Second * 3)
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for !brk2.Health().Ready && time.Now().Before(deadline) {
		<-tick.C
	}
	if !brk2.Health().Ready {
		t.Fatal("not ready")
	}
	s.clk.Advance(2 * time.Minute)
	s.waitAdapterReady(t)

	// Old bearer MUST now be rejected with 401 Unauthorized because B28 revoked the grant!
	checkOld, _ := http.NewRequest(http.MethodGet, "https://"+s.adapterPubAddr+"/v1.0/user/devices", http.NoBody)
	checkOld.Header.Set("Authorization", "Bearer "+access)
	checkOld.Header.Set("X-Request-Id", "req-after-b28")
	oldResp, err := hc.Do(checkOld)
	if err != nil || oldResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old bearer must return 401 after B28 A->B->A installation change: resp=%v err=%v", oldResp, err)
	}
	_ = oldResp.Body.Close()
	fresh, _ := s.link(t)
	newReq, _ := http.NewRequest(http.MethodGet, "https://"+s.adapterPubAddr+"/v1.0/user/devices", http.NoBody)
	newReq.Header.Set("Authorization", "Bearer "+fresh)
	newReq.Header.Set("X-Request-Id", "req-new-b28")
	resp, err := hc.Do(newReq)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("discovery after relink: %d", resp.StatusCode)
	}

}

func TestBrokerModeB29MappingChangePreservesLinkAndDiscardsCache(t *testing.T) {
	s := startBrokerAndAdapterStack(t, true)
	s.waitAdapterReady(t)

	// Link and run one thermostat action so we have a cached Request bound to mapping_gen=1.
	access, _ := s.link(t)
	hc := s.publicClient()
	s.clk.Advance(time.Minute)
	s.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(
		simulator.ServiceChangesJSON(simulator.ClimateStateJSON("climate.living_thermostat", "heat", map[string]any{
			"temperature": 21.0, "min_temp": 16.0, "max_temp": 24.0, "target_temp_step": 0.5,
			"supported_features": 1, "hvac_modes": []string{"off", "heat"},
		})),
	))
	actPayload := `{"payload":{"devices":[{"id":"living-thermostat","capabilities":[{"type":"devices.capabilities.range","state":{"instance":"temperature","value":21}}]}]}}`
	req1, _ := http.NewRequest(http.MethodPost, "https://"+s.adapterPubAddr+"/v1.0/user/devices/action", strings.NewReader(actPayload))
	req1.Header.Set("Authorization", "Bearer "+access)
	req1.Header.Set("X-Request-Id", "req-b29-map-1")
	req1.Header.Set("Content-Type", "application/json")
	resp1, err := hc.Do(req1)
	if err != nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("initial action: resp=%v err=%v", resp1, err)
	}
	_ = resp1.Body.Close()

	// Keep a second request pending across reconciliation, using the real bearer middleware.
	_, commands, pending := s.adp.prepareActions("pending-b29", yandex.DecodeActions([]byte(actPayload)))
	pending.Payload = sha256.Sum256([]byte(actPayload))
	withBearer := func(work func(context.Context, oauth.Identity)) {
		req := httptest.NewRequest(http.MethodPost, "/v1.0/user/devices/action", http.NoBody)
		req.Header.Set("Authorization", "Bearer "+access)
		called := false
		s.adp.grants.User(func(_ http.ResponseWriter, r *http.Request, id oauth.Identity) {
			called = true
			work(r.Context(), id)
		})(httptest.NewRecorder(), req)
		if !called {
			t.Fatal("bearer rejected")
		}
	}
	withBearer(func(ctx context.Context, id oauth.Identity) {
		if err := s.adp.reserveAction(ctx, id, &pending); err != nil {
			t.Fatal(err)
		}
	})

	// Stop Broker, perform offline M1 -> M2 -> M1 mapping change on Broker (same HA installation_id!),
	// so mapping_generation increments 1 -> 2 -> 3 while installation_fp stays UNCHANGED!
	s.brokerStop()
	st2, err := broker.OpenStore(s.brokerCfg)
	if err != nil {
		t.Fatalf("reopen broker store: %v", err)
	}
	altDevices := append([]config.Device(nil), s.brokerCfg.Devices...)
	altDevices[1].Entity = "climate.living_thermostat_alt"
	regAlt, err := device.Compile(altDevices)
	if err != nil {
		t.Fatal(err)
	}
	regOrig, err := device.Compile(s.brokerCfg.Devices)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st2.ReconcileConfig(context.Background(), s.brokerCfg, regAlt, s.clk.Now()); err != nil {
		t.Fatalf("reconcile M2: %v", err)
	}
	snapM1Again, err := st2.ReconcileConfig(context.Background(), s.brokerCfg, regOrig, s.clk.Now())
	if err != nil {
		t.Fatalf("reconcile M1 again: %v", err)
	}
	if snapM1Again.Data.Mappings["living-thermostat"].Generation != 3 {
		t.Fatalf("expected mapping_generation=3 after M1->M2->M1, got %d", snapM1Again.Data.Mappings["living-thermostat"].Generation)
	}
	bHA2, err := homeassistant.New(s.brokerCfg.HomeAssistant.HomeAssistant(), regOrig)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.sim.AddLiveSession(simulator.CompactAddFrame(map[string]map[string]any{
		"sensor.living_temp":     {"s": "21.5", "a": map[string]any{"unit_of_measurement": "°C", "device_class": "temperature"}},
		"sensor.living_humidity": {"s": "45", "a": map[string]any{"unit_of_measurement": "%", "device_class": "humidity"}},
		"climate.living_thermostat": {
			"s": "heat",
			"a": map[string]any{
				"temperature": 20.0, "min_temp": 16.0, "max_temp": 24.0, "target_temp_step": 0.5,
				"supported_features": 1, "hvac_modes": []string{"off", "heat"},
			},
		},
	}))
	brk2, err := broker.New(s.brokerCfg, regOrig, bHA2, st2, snapM1Again, broker.Options{
		Now: s.clk.Now, OperatorLog: io.Discard, AuditLog: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	bTCP2, err := net.Listen("tcp", s.brokerCfg.Listen)
	if err != nil {
		t.Fatal(err)
	}
	bCtrlDir2, err := broker.LockControl()
	if err != nil {
		t.Fatal(err)
	}
	bCtrlLn2, err := bCtrlDir2.Listen(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	bCtx2, bCancel2 := context.WithCancel(context.Background())
	bDone2 := make(chan struct{})
	go func() {
		defer close(bDone2)
		_ = brk2.ServeListeners(bCtx2, brk2.WrapListener(bTCP2), bCtrlLn2)
	}()
	t.Cleanup(func() {
		bCancel2()
		<-bDone2
		_ = bCtrlLn2.Close()
		_ = bCtrlDir2.Close()
		st2.Close()
	})
	s.clk.Advance(2 * time.Minute)
	s.waitAdapterReady(t)

	view, _ := brk2.ConfirmLimitsSnapshot()
	if _, err := brk2.ConfirmLimits(t.Context(), broker.ConfirmLimitsRequest{LimitsDigest: view.LimitsDigest}); err != nil {
		t.Fatal(err)
	}
	before := len(s.sim.Posts())
	withBearer(func(ctx context.Context, id oauth.Identity) {
		if err := s.adp.executeReserved(ctx, ctx, id, commands, &pending); !errors.Is(err, errConflict) {
			t.Fatalf("discarded action: %v", err)
		}
	})
	if len(s.sim.Posts()) != before {
		t.Fatal("old action dispatched to replacement")
	}
	// B29: Link MUST survive (query with existing bearer returns 200!),
	// AND replaying req-b29-map-1 MUST return 400 (Discarded marker retained — never replays stale DONE!).
	qReq, _ := http.NewRequest(http.MethodPost, "https://"+s.adapterPubAddr+"/v1.0/user/devices/query", strings.NewReader(`{"devices":[{"id":"living-climate"}]}`))
	qReq.Header.Set("Authorization", "Bearer "+access)
	qReq.Header.Set("X-Request-Id", "req-b29-query")
	qReq.Header.Set("Content-Type", "application/json")
	qResp, err := hc.Do(qReq)
	if err != nil || qResp.StatusCode != http.StatusOK {
		t.Fatalf("B29 link must survive same-installation mapping change: resp=%v err=%v", qResp, err)
	}
	_ = qResp.Body.Close()

	staleReq, _ := http.NewRequest(http.MethodPost, "https://"+s.adapterPubAddr+"/v1.0/user/devices/action", strings.NewReader(actPayload))
	staleReq.Header.Set("Authorization", "Bearer "+access)
	staleReq.Header.Set("X-Request-Id", "req-b29-map-1")
	staleReq.Header.Set("Content-Type", "application/json")
	staleResp, err := hc.Do(staleReq)
	if err != nil || staleResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("B29 stale cached action replay must be discarded (400): resp=%v err=%v", staleResp, err)
	}
	_ = staleResp.Body.Close()
}

func TestBrokerRevokeClientDuringPost(t *testing.T) {
	s := startBrokerAndAdapterStack(t, true)
	s.waitAdapterReady(t)
	access, _ := s.link(t)
	hc := s.publicClient()
	s.clk.Advance(time.Minute)
	held := s.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")
	const payload = `{"payload":{"devices":[{"id":"living-thermostat","capabilities":[{"type":"devices.capabilities.range","state":{"instance":"temperature","value":22}}]}]}}`
	call := func() (int, string) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+s.adapterPubAddr+"/v1.0/user/devices/action", strings.NewReader(payload))
		if err != nil {
			return 0, ""
		}
		req.Header.Set("Authorization", "Bearer "+access)
		req.Header.Set("X-Request-Id", "req-control-held")
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			return 0, ""
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	check := func() {
		status, body := call()
		if status != http.StatusOK || !strings.Contains(body, `"DEVICE_UNREACHABLE"`) || strings.Contains(body, `"DONE"`) {
			t.Errorf("expected unreachable after client removal, status=%d", status)
		}
	}
	done := make(chan struct{})
	go func() { defer close(done); check() }()
	select {
	case post := <-held:
		defer post.Respond(simulator.JSONResponse("[]"))
	case <-time.After(3 * time.Second):
		t.Fatal("POST did not reach simulator")
	}
	report, code, err := broker.ControlRevokeClient(s.brokerClientSPKI)
	if err != nil || code != 3 || report.WritesAlreadyHandedOff != 1 || !report.Persisted {
		t.Fatalf("revoke during POST: exit=%d err=%v", code, err)
	}
	<-done
	if err := broker.ControlAdmitClient(s.brokerClientSPKI, 0); err != nil {
		t.Fatal(err)
	}
	s.clk.Advance(time.Minute)
	s.waitAdapterReady(t)
	check()
	if len(s.sim.Posts()) != 1 {
		t.Fatal("uncertain POST was repeated")
	}
}
