//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/app"
	"github.com/miron4dev/alisa-ha-adapter/internal/broker"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

func TestAdapterCLIBrokerCheckInitRecoverAndRevokeExit3(t *testing.T) {
	// 1. Test `revoke` CLI exit code 3 when Unix /revoke returns 200 JSON with nonzero in-flight counts!
	runDir, err := os.MkdirTemp("/tmp", "aha-cli-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })
	_ = os.Chmod(runDir, 0o700)
	t.Setenv("ALISA_HA_RUNTIME_DIR", runDir)

	sockPath := filepath.Join(runDir, "control.sock")
	uln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(sockPath, 0o600)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /revoke", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(app.RevokeReport{Revoked: true, HandedOff: 1, Uncertain: 0})
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(uln) }()
	t.Cleanup(func() { _ = srv.Close() })

	var out, errBuf bytes.Buffer
	if code := runWithInput([]string{"revoke"}, strings.NewReader(""), &out, &errBuf); code != 3 || !strings.Contains(errBuf.String(), "handed-off") {
		t.Fatalf("revoke with handed_off_in_flight=1: got code=%d stderr=%q want 3", code, errBuf.String())
	}
	_ = srv.Close()

	// 2. Test `check`, `init`, `recover` in Broker mode against a live Broker + HA simulator!
	sim := simulator.NewControlled("cli-brk-ha-token")
	t.Cleanup(sim.Close)
	sim.SetDefault(http.MethodGet, "/api/config", simulator.JSONResponse(simulator.ConfigUnitJSON("°C")))
	_ = sim.AddLiveSession(simulator.CompactAddFrame(map[string]map[string]any{
		"sensor.living_temp": {"s": "21.0", "a": map[string]any{"unit_of_measurement": "°C", "device_class": "temperature"}},
		"climate.living": {
			"s": "heat",
			"a": map[string]any{"temperature": 20.0, "min_temp": 16.0, "max_temp": 24.0, "target_temp_step": 0.5, "supported_features": 1, "hvac_modes": []string{"off", "heat"}},
		},
	}))

	dir := t.TempDir()
	now := time.Now().Truncate(time.Second)
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cli-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	mkLeaf := func(serial int64, ekus []x509.ExtKeyUsage, dns []string) ([]byte, []byte, string) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "leaf"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: ekus,
			DNSNames: dns, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		parsed, _ := x509.ParseCertificate(der)
		kDER, _ := x509.MarshalECPrivateKey(k)
		spki := broker.SPKIDigest(parsed)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER}),
			hex.EncodeToString(spki[:])
	}
	srvCert, srvKey, _ := mkLeaf(2, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, []string{"localhost"})
	cliCert, cliKey, cliSPKI := mkLeaf(3, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, []string{"adapter.broker.local"})

	for _, p := range []string{"bs", "bi", "as", "ai"} {
		_ = os.MkdirAll(filepath.Join(dir, p), 0o700)
		_ = os.Chmod(filepath.Join(dir, p), 0o700)
	}
	bRun, _ := os.MkdirTemp("/tmp", "aha-cb-*")
	t.Cleanup(func() { _ = os.RemoveAll(bRun) })
	_ = os.Chmod(bRun, 0o700)
	t.Setenv("ALISA_HA_BROKER_RUNTIME_DIR", bRun)

	w := func(name string, b []byte, m os.FileMode) string {
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, b, m)
		_ = os.Chmod(p, m)
		return p
	}
	caFile := w("ca.crt", caPEM, 0o644)
	srvCertFile := w("srv.crt", append(srvCert, caPEM...), 0o644)
	srvKeyFile := w("srv.key", srvKey, 0o600)
	cliCertFile := w("cli.crt", cliCert, 0o644)
	cliKeyFile := w("cli.key", cliKey, 0o600)
	haCAFile := w("ha-ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sim.Server.Certificate().Raw}), 0o644)
	haTokFile := w("ha.token", []byte("cli-brk-ha-token\n"), 0o600)
	notifyFile := w("notify.token", []byte("notify-tok\n"), 0o600)
	oauthFile := w("oauth.secret", []byte("oauth-sec\n"), 0o600)

	bTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bAddr := bTCP.Addr().String()
	bCfgFile := w("broker.yaml", []byte(fmt.Sprintf(`listen: %q
tls: { cert_file: %q, key_file: %q }
client_ca_file: %q
allowed_client_dns: "adapter.broker.local"
state_dir: %q
installation_dir: %q
home_assistant:
  url: %q
  installation_id: "home-cli"
  token_file: %q
  ca_file: %q
devices:
  - id: "living-climate"
    type: "sensor.climate"
    name: "Living Climate"
    room: "Living Room"
    properties:
      temperature: { primary: { entity: "sensor.living_temp" } }
  - id: "living-thermostat"
    type: "thermostat"
    name: "Living Thermostat"
    room: "Living Room"
    entity: "climate.living"
    min: 16
    max: 24
    step: 0.5
`, bAddr, srvCertFile, srvKeyFile, caFile, filepath.Join(dir, "bs"), filepath.Join(dir, "bi"), sim.URL(), haTokFile, haCAFile)), 0o644)

	bCfg, err := broker.LoadConfig(bCfgFile)
	if err != nil {
		t.Fatal(err)
	}
	bReg, err := device.Compile(bCfg.Devices)
	if err != nil {
		t.Fatal(err)
	}
	if err := broker.InitStore(bCfg, bReg); err != nil {
		t.Fatal(err)
	}
	if err := broker.OfflineAdmitClient(bCfg, cliSPKI, 0, now); err != nil {
		t.Fatal(err)
	}
	bStore, err := broker.OpenStore(bCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bStore.Close)
	bSnap, err := bStore.ReconcileConfig(context.Background(), bCfg, bReg, now)
	if err != nil {
		t.Fatal(err)
	}
	bHA, err := homeassistant.New(bCfg.HomeAssistant.HomeAssistant(), bReg)
	if err != nil {
		t.Fatal(err)
	}
	clkNow := now
	brk, err := broker.New(bCfg, bReg, bHA, bStore, bSnap, broker.Options{
		Now: func() time.Time { return clkNow }, OperatorLog: io.Discard, AuditLog: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	bCtrlDir, err := broker.LockControl()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bCtrlDir.Close() })
	bCtrlLn, err := bCtrlDir.Listen(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bCtrlLn.Close() })
	bCtx, bCancel := context.WithCancel(context.Background())
	bDone := make(chan struct{})
	go func() {
		defer close(bDone)
		_ = brk.ServeListeners(bCtx, brk.WrapListener(bTCP), bCtrlLn)
	}()
	t.Cleanup(func() { bCancel(); <-bDone })

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !brk.Health().Ready {
		time.Sleep(15 * time.Millisecond)
	}
	clkNow = clkNow.Add(2 * time.Minute)

	aCfgFile := w("adapter.yaml", []byte(fmt.Sprintf(`listen: "127.0.0.1:8443"
tls: { cert_file: %q, key_file: %q }
state_dir: %q
installation_dir: %q
broker:
  url: %q
  ca_file: %q
  client_cert_file: %q
  client_key_file: %q
yandex:
  skill_id: "skill-1"
  notify_token_file: %q
  oauth_client_id: "client-1"
  oauth_client_secret_file: %q
devices:
  - id: "living-climate"
    type: "sensor.climate"
    name: "Living Climate"
    room: "Living Room"
    properties: ["temperature"]
  - id: "living-thermostat"
    type: "thermostat"
    name: "Living Thermostat"
    room: "Living Room"
`, srvCertFile, srvKeyFile, filepath.Join(dir, "as"), filepath.Join(dir, "ai"),
		"https://"+bAddr, caFile, cliCertFile, cliKeyFile, notifyFile, oauthFile)), 0o644)

	out.Reset()
	errBuf.Reset()
	if code := runWithInput([]string{"check", "--config", aCfgFile}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("broker check CLI: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runWithInput([]string{"init", "--config", aCfgFile}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("broker init CLI: code=%d err=%q", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runWithInput([]string{"recover", "--config", aCfgFile}, strings.NewReader("RECOVER\n"), &out, &errBuf); code != 0 {
		t.Fatalf("broker recover CLI: code=%d err=%q", code, errBuf.String())
	}
}
