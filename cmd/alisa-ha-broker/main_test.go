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
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/broker"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

type cliFixture struct {
	cfgPath    string
	runtimeDir string
	spki1      string
	spki2      string
	sim        *simulator.Controlled
	live       *simulator.LiveSession
}

func newCLIFixture(t *testing.T) *cliFixture {
	t.Helper()
	sim := simulator.NewControlled("cli-ha-token")
	t.Cleanup(sim.Close)
	sim.SetDefault(http.MethodGet, "/api/config", simulator.JSONResponse(simulator.ConfigUnitJSON("°C")))
	sim.SetDefault(http.MethodGet, "/api/states/sensor.room_temp", simulator.JSONResponse(
		simulator.ClimateStateJSON("sensor.room_temp", "21.5", map[string]any{"unit_of_measurement": "°C", "device_class": "temperature"}),
	))
	sim.SetDefault(http.MethodGet, "/api/states/climate.room_heater", simulator.JSONResponse(
		simulator.ClimateStateJSON("climate.room_heater", "heat", map[string]any{
			"temperature":        20.0,
			"min_temp":           16.0,
			"max_temp":           24.0,
			"target_temp_step":   0.5,
			"supported_features": 1,
			"hvac_modes":         []string{"off", "heat"},
		}),
	))
	live := sim.AddLiveSession(simulator.CompactAddFrame(map[string]map[string]any{
		"sensor.room_temp": {
			"s": "21.5",
			"a": map[string]any{"unit_of_measurement": "°C", "device_class": "temperature"},
		},
		"climate.room_heater": {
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
	stateDir := filepath.Join(dir, "state")
	instDir := filepath.Join(dir, "inst")
	runtimeDir, err := os.MkdirTemp("/tmp", "ahb-cli-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runtimeDir) })
	for _, d := range []string{stateDir, instDir, runtimeDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
		_ = os.Chmod(d, 0o700)
	}
	t.Setenv("ALISA_HA_BROKER_RUNTIME_DIR", runtimeDir)

	now := time.Now()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "cli-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	mkLeaf := func(serial int64, ekus []x509.ExtKeyUsage, dns []string) ([]byte, []byte, string) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "leaf"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  ekus,
			DNSNames:     dns,
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		parsed, _ := x509.ParseCertificate(der)
		cPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		kDER, _ := x509.MarshalECPrivateKey(k)
		kPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER})
		spki := broker.SPKIDigest(parsed)
		return cPEM, kPEM, hex.EncodeToString(spki[:])
	}

	srvCertPEM, srvKeyPEM, _ := mkLeaf(2, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, []string{"localhost"})
	_, _, spki1 := mkLeaf(3, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, []string{"adapter.broker.local"})
	_, _, spki2 := mkLeaf(4, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, []string{"adapter.broker.local"})

	srvCertPath := filepath.Join(dir, "srv.crt")
	srvKeyPath := filepath.Join(dir, "srv.key")
	clientCAPath := filepath.Join(dir, "client-ca.crt")
	haCAPath := filepath.Join(dir, "ha-ca.crt")
	haTokenPath := filepath.Join(dir, "ha.token")

	_ = os.WriteFile(srvCertPath, append(srvCertPEM, caPEM...), 0o644)
	_ = os.WriteFile(srvKeyPath, srvKeyPEM, 0o600)
	_ = os.Chmod(srvKeyPath, 0o600)
	_ = os.WriteFile(clientCAPath, caPEM, 0o644)
	haCAPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sim.Server.Certificate().Raw})
	_ = os.WriteFile(haCAPath, haCAPEM, 0o644)
	_ = os.WriteFile(haTokenPath, []byte("cli-ha-token\n"), 0o600)
	_ = os.Chmod(haTokenPath, 0o600)

	// Pick an ephemeral free port for serve.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("find port: %v", err)
	}
	listenAddr := ln.Addr().String()
	_ = ln.Close()

	cfgYAML := fmt.Sprintf(`listen: %q
tls:
  cert_file: %q
  key_file: %q
client_ca_file: %q
allowed_client_dns: "adapter.broker.local"
state_dir: %q
installation_dir: %q
home_assistant:
  url: %q
  installation_id: "home-cli-1"
  token_file: %q
  ca_file: %q
devices:
  - id: "room-climate"
    type: "sensor.climate"
    name: "Room Climate"
    room: "Room"
    properties:
      temperature:
        primary:
          entity: "sensor.room_temp"
  - id: "room-heater"
    type: "thermostat"
    name: "Room Heater"
    room: "Room"
    entity: "climate.room_heater"
    min: 16
    max: 24
    step: 0.5
`, listenAddr, srvCertPath, srvKeyPath, clientCAPath, stateDir, instDir, sim.URL(), haTokenPath, haCAPath)

	cfgPath := filepath.Join(dir, "broker.yaml")
	_ = os.WriteFile(cfgPath, []byte(cfgYAML), 0o644)

	return &cliFixture{
		cfgPath:    cfgPath,
		runtimeDir: runtimeDir,
		spki1:      spki1,
		spki2:      spki2,
		sim:        sim,
		live:       live,
	}
}

func TestCLIUsageVersionHelpAndOfflineCommands(t *testing.T) {
	f := newCLIFixture(t)

	// Help & version.
	var out, errBuf bytes.Buffer
	if code := runWithInput(nil, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Usage: alisa-ha-broker") {
		t.Fatalf("default help: code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := runWithInput([]string{"version"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "alisa-ha-broker") {
		t.Fatalf("version: code=%d out=%q", code, out.String())
	}

	// Bad usages MUST return exit code 2 (never collide with exit code 3!).
	for _, badArgs := range [][]string{
		{"unknown"},
		{"help", "extra"},
		{"version", "extra"},
		{"health", "extra"},
		{"init"},
		{"init", "--bad", "x"},
		{"admit-client"},
		{"admit-client", "--spki"},
		{"admit-client", "--spki", f.spki1, "--rotate-ttl", "bogus"},
		{"admit-client", "--unknown"},
		{"extend-rotation", "--spki", f.spki1},
		{"extend-rotation", "--spki", f.spki1, "--ttl", "bogus"},
		{"extend-rotation", "--bad"},
		{"revoke-client", "--bad"},
		{"revoke-client", "--spki"},
		{"confirm-limits", "--bad"},
		{"confirm-limits", "--expect-digest"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := runWithInput(badArgs, strings.NewReader(""), &out, &errBuf); code != 2 {
			t.Fatalf("bad args %v: got exit %d want 2", badArgs, code)
		}
	}

	// check --config verifies HA unit and entities read-only.
	out.Reset()
	errBuf.Reset()
	if code := runWithInput([]string{"check", "--config", f.cfgPath}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("check: code=%d err=%q", code, errBuf.String())
	}

	// init --config initializes empty allowlist & locked writes.
	out.Reset()
	errBuf.Reset()
	if code := runWithInput([]string{"init", "--config", f.cfgPath}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("init: code=%d err=%q", code, errBuf.String())
	}
	// Second init fails with exit 1.
	if code := runWithInput([]string{"init", "--config", f.cfgPath}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("second init: got %d want 1", code)
	}

	// Offline admit-client & revoke-client.
	out.Reset()
	errBuf.Reset()
	if code := runWithInput([]string{"admit-client", "--spki", f.spki1, "--config", f.cfgPath}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("offline admit-client: code=%d err=%q", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runWithInput([]string{"revoke-client", "--spki", f.spki1, "--config", f.cfgPath}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("offline revoke-client: code=%d err=%q", code, errBuf.String())
	}

	// recover cancelled on wrong confirmation, succeeds on RECOVER.
	out.Reset()
	errBuf.Reset()
	if code := runWithInput([]string{"recover", "--config", f.cfgPath}, strings.NewReader("NO\n"), &out, &errBuf); code != 1 {
		t.Fatalf("recover cancel: got %d want 1", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := runWithInput([]string{"recover", "--config", f.cfgPath}, strings.NewReader("RECOVER\n"), &out, &errBuf); code != 0 {
		t.Fatalf("recover confirm: code=%d err=%q", code, errBuf.String())
	}
}

func TestCLIOnlineControlCommandsAgainstRunningBroker(t *testing.T) {
	f := newCLIFixture(t)

	// Initialize store first.
	var out, errBuf bytes.Buffer
	if code := runWithInput([]string{"init", "--config", f.cfgPath}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("init: code=%d err=%q", code, errBuf.String())
	}

	// Start Broker serve in background goroutine.
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- broker.Serve(ctx, f.cfgPath, &bytes.Buffer{}, &bytes.Buffer{})
	}()
	t.Cleanup(func() {
		cancel()
		<-serveErr
	})

	// Wait until health returns exit 0 (ready=true).
	deadline := time.Now().Add(5 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		out.Reset()
		errBuf.Reset()
		if runWithInput([]string{"health"}, strings.NewReader(""), &out, &errBuf) == 0 {
			ready = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("broker health never became ready: out=%q err=%q", out.String(), errBuf.String())
	}

	// Online admit-client (key1), then rotate to key2, then extend-rotation on key1.
	out.Reset()
	errBuf.Reset()
	if code := runWithInput([]string{"admit-client", "--spki", f.spki1}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("online admit key1: code=%d err=%q", code, errBuf.String())
	}
	if code := runWithInput([]string{"admit-client", "--spki", f.spki2, "--rotate-ttl", "12h"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("online admit key2: code=%d err=%q", code, errBuf.String())
	}
	if code := runWithInput([]string{"extend-rotation", "--spki", f.spki1, "--ttl", "24h"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("online extend-rotation key1: code=%d err=%q", code, errBuf.String())
	}

	// confirm-limits: cancel first, then wrong digest, then a noninteractive CONFIRM.
	out.Reset()
	errBuf.Reset()
	if code := runWithInput([]string{"confirm-limits"}, strings.NewReader("NOPE\n"), &out, &errBuf); code != 1 {
		t.Fatalf("confirm-limits cancel: got %d want 1", code)
	}
	if !strings.Contains(out.String(), "climate.room_heater") {
		t.Fatalf("confirm-limits must display HA entity name: %s", out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runWithInput([]string{"confirm-limits", "--expect-digest", strings.Repeat("0", 64)}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("confirm-limits bad digest: got %d want 1", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := runWithInput([]string{"confirm-limits"}, strings.NewReader("CONFIRM\n"), &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "--expect-digest") {
		t.Fatalf("confirm-limits CONFIRM: code=%d err=%q", code, errBuf.String())
	}

	// Online revoke-client --spki key1, then revoke-client (all).
	out.Reset()
	errBuf.Reset()
	if code := runWithInput([]string{"revoke-client", "--spki", f.spki1}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("online revoke key1: code=%d err=%q", code, errBuf.String())
	}
	// Online revoke unknown key fails with exit 1.
	if code := runWithInput([]string{"revoke-client", "--spki", strings.Repeat("c", 64)}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("online revoke unknown: got %d want 1", code)
	}
	// Confirm-limits with matching --expect-digest succeeds non-interactively!
	view, err := broker.ControlGetConfirmLimits()
	if err != nil {
		t.Fatalf("ControlGetConfirmLimits: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runWithInput([]string{"confirm-limits", "--expect-digest", hex.EncodeToString(view.LimitsDigest[:])}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("confirm-limits --expect-digest: code=%d err=%q", code, errBuf.String())
	}
	// Online revoke all.
	out.Reset()
	errBuf.Reset()
	if code := runWithInput([]string{"revoke-client"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("online revoke all: code=%d err=%q", code, errBuf.String())
	}
}

func TestCLIErrorPaths(t *testing.T) {
	f := newCLIFixture(t)
	var out, errBuf bytes.Buffer

	for _, args := range [][]string{
		{"admit-client", "--spki", f.spki1, "--rotate-ttl"},
		{"admit-client", "--spki", f.spki1, "--config"},
		{"extend-rotation", "--spki"},
		{"extend-rotation", "--spki", f.spki1, "--ttl"},
		{"revoke-client", "--config"},
	} {
		if code := runWithInput(args, strings.NewReader(""), &out, &errBuf); code != 2 {
			t.Fatalf("missing argument %v: got %d", args, code)
		}
	}
	for _, args := range [][]string{
		{"admit-client", "--spki", f.spki1, "--config", f.cfgPath},
		{"revoke-client", "--config", f.cfgPath},
	} {
		out.Reset()
		errBuf.Reset()
		if code := runWithInput(args, strings.NewReader(""), &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "recover") {
			t.Fatalf("missing store %v: code %d, err=%q", args, code, errBuf.String())
		}
	}
	// Missing config file fails with exit 1 across check/init/recover/serve/offline admit/offline revoke.
	missing := filepath.Join(t.TempDir(), "missing.yaml")
	for _, args := range [][]string{
		{"check", "--config", missing},
		{"init", "--config", missing},
		{"recover", "--config", missing},
		{"serve", "--config", missing},
		{"admit-client", "--spki", f.spki1, "--config", missing},
		{"revoke-client", "--spki", f.spki1, "--config", missing},
	} {
		out.Reset()
		errBuf.Reset()
		if code := runWithInput(args, strings.NewReader("RECOVER\n"), &out, &errBuf); code != 1 {
			t.Fatalf("missing config %v: got %d want 1", args, code)
		}
	}

	// Online control commands when Broker is NOT running fail with exit 1.
	for _, args := range [][]string{
		{"health"},
		{"admit-client", "--spki", f.spki1},
		{"extend-rotation", "--spki", f.spki1, "--ttl", "1h"},
		{"revoke-client"},
		{"confirm-limits"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := runWithInput(args, strings.NewReader(""), &out, &errBuf); code != 1 {
			t.Fatalf("offline broker %v: got %d want 1", args, code)
		}
	}

	// check fails on incompatible HA unit (°F).
	f.sim.SetDefault(http.MethodGet, "/api/config", simulator.JSONResponse(simulator.ConfigUnitJSON("°F")))
	out.Reset()
	errBuf.Reset()
	if code := runWithInput([]string{"check", "--config", f.cfgPath}, strings.NewReader(""), &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "Incompatible HA temperature unit") {
		t.Fatalf("check °F: code=%d err=%q", code, errBuf.String())
	}

	// check fails on unreachable HA entity.
	f.sim.SetDefault(http.MethodGet, "/api/config", simulator.JSONResponse(simulator.ConfigUnitJSON("°C")))
	f.sim.SetDefault(http.MethodGet, "/api/states/sensor.room_temp", simulator.StatusResponse(http.StatusNotFound, ""))
	out.Reset()
	errBuf.Reset()
	if code := runWithInput([]string{"check", "--config", f.cfgPath}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("check missing entity: code=%d err=%q", code, errBuf.String())
	}
}

// An io.Pipe cannot reproduce the runtime's SIGPIPE handling for fd 1 and 2.
func TestServeBrokenAuditPipe(t *testing.T) {
	if cfg := os.Getenv("BROKER_TEST_PIPE_CONFIG"); cfg != "" {
		os.Exit(runWithInput([]string{"serve", "--config", cfg}, os.Stdin, os.Stdout, os.Stderr))
	}
	f := newCLIFixture(t)
	var out bytes.Buffer
	if runWithInput([]string{"init", "--config", f.cfgPath}, os.Stdin, &out, &out) != 0 {
		t.Fatal("init failed")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	defer w.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestServeBrokenAuditPipe$")
	cmd.Env = append(os.Environ(), "BROKER_TEST_PIPE_CONFIG="+f.cfgPath)
	cmd.Stderr = w
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var result error
	go func() { result = cmd.Wait(); close(done) }()
	defer func() { cancel(); <-done }()
	waitHealth := func(failures uint64) {
		t.Helper()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-done:
				t.Fatalf("broker stopped with closed audit pipe: %v", result)
			case <-ctx.Done():
				t.Fatal("missing audit health evidence")
			case <-tick.C:
				out.Reset()
				ready, err := broker.ControlHealth(&out)
				var h broker.HealthReport
				if err == nil && ready && json.Unmarshal(out.Bytes(), &h) == nil && h.OperatorWriteFailures == failures && h.DroppedLogEntries == failures && h.DroppedAuditEntries == 0 {
					return
				}
			}
		}
	}
	waitHealth(0)
	if err := broker.ControlAdmitClient(f.spki1, 0); err != nil {
		t.Fatal(err)
	}
	waitHealth(1)
	if report, code, err := broker.ControlRevokeClient(f.spki1); err != nil || code != 0 || !report.Persisted || report.Removed != 1 {
		t.Fatalf("revoke: exit=%d, error=%v", code, err)
	}
	waitHealth(2)
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	<-done
	if result != nil {
		t.Fatal(result)
	}
}
