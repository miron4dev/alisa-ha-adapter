package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

func TestServeProcess(t *testing.T) {
	if path := os.Getenv("MIR37_TEST_CONFIG"); path != "" {
		os.Exit(run([]string{"serve", "--config", path}, os.Stdout, os.Stderr))
	}
}

func noSecrets(t *testing.T, data string) {
	t.Helper()
	for _, marker := range []string{"synthetic-", "private-marker", "PRIVATE KEY", "Bearer ", "access_token"} {
		if strings.Contains(data, marker) {
			t.Fatal("secret marker in output")
		}
	}
}

func startAdapter(t *testing.T, path string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestServeProcess$")
	cmd.Env = append(os.Environ(), "MIR37_TEST_CONFIG="+path)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
		noSecrets(t, buf.String())
		for _, line := range bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n")) {
			if !json.Valid(line) && cmd.ProcessState.Success() {
				t.Error("non-JSON runtime log")
			}
		}
	})
	return cmd
}

func waitHealth(t *testing.T, code int, want ...string) {
	t.Helper()
	var out, diag bytes.Buffer
	for until := time.Now().Add(8 * time.Second); time.Now().Before(until); time.Sleep(20 * time.Millisecond) {
		out.Reset()
		diag.Reset()
		got := run([]string{"health"}, &out, &diag)
		noSecrets(t, out.String()+diag.String())
		ok := got == code && diag.Len() == 0 && json.Valid(out.Bytes())
		for _, field := range want {
			ok = ok && strings.Contains(out.String(), field)
		}
		if ok {
			return
		}
	}
	t.Fatalf("health did not reach %v: %s %s", want, out.String(), diag.String())
}

func TestServeLifecycle(t *testing.T) {
	dir, doc := localInputs(t, "studio")
	// Unix socket names are limited to 104 bytes on Darwin.
	runtime, err := os.MkdirTemp("", "serve-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(runtime)
	t.Setenv("ALISA_HA_RUNTIME_DIR", runtime)
	record := filepath.Join(dir, "installation", "installation.json")
	marker := func(value string) bool {
		data, err := os.ReadFile(record)
		return err == nil && bytes.Contains(data, []byte(`"marker":"`+value+`"`))
	}
	var serving atomic.Bool
	var calls, checks atomic.Int32
	data := responses("studio")
	sim := simulator.New("synthetic-ha", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || data[r.URL.Path] == "" {
			t.Error("unexpected HA operation")
			w.WriteHeader(400)
			return
		}
		if serving.Load() && r.URL.Path == configPath && checks.Add(1) == 1 {
			http.Error(w, "private-marker", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprint(w, data[r.URL.Path])
	}))
	live := make(chan simulator.Frame, 2)
	frame := simulator.Frame{Event: json.RawMessage(`{"a":{"climate.zone_7":{"s":"heat","a":{"temperature":20,"min_temp":18,"max_temp":22,"supported_features":1,"hvac_modes":["heat"],"current_humidity":43}},"sensor.wall_probe":{"s":"20","a":{"unit_of_measurement":"°C"}}}}`)}
	sim.Reset([]simulator.Session{{Status: 503}, {Frames: []simulator.Frame{frame}, Live: live}, {RejectAuth: true}, {Status: 503}})
	ha := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if serving.Load() && !marker("clean") {
			t.Error("HA reached without verified clean storage")
		}
		sim.ServeHTTP(w, r)
	}))
	defer ha.Close()
	defer sim.Reset(nil)

	ca := filepath.Join(dir, "root.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ha.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	defer ln.Close()
	doc = strings.NewReplacer(":8443", addr, "https://ha.example.org", ha.URL+"\n  ca_file: "+ca).Replace(doc)
	path := filepath.Join(dir, "adapter.yaml")
	if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	command := func(name string, code int) {
		t.Helper()
		var out, diag bytes.Buffer
		if got := runWithInput([]string{name, "--config", path}, strings.NewReader("RECOVER\n"), &out, &diag); got != code {
			t.Fatalf("%s exit %d: %s", name, got, diag.String())
		}
		noSecrets(t, out.String()+diag.String())
	}
	command("serve", 1)
	command("init", 0)
	if calls.Load() != 0 {
		t.Fatal("HA contacted during offline commands")
	}
	// Failed bind before admission drains an empty run. There is no HA
	// activity and a corrected port can be started without a reset.
	command("serve", 1)
	if calls.Load() != 0 || !marker("clean") {
		t.Fatal("port conflict contacted HA or poisoned storage")
	}
	ln.Close()
	command("check", 0)
	serving.Store(true)
	cmd := startAdapter(t, path)
	waitHealth(t, 1, `"live":true`, `"ready":false`, `"fault":"ha_unavailable"`, `"snapshot_ready":false`)
	if !marker("clean") {
		t.Fatal("expected clean marker on verified startup")
	}
	testPublic(t, dir, addr)
	for range 2 {
		var out, diag bytes.Buffer
		if run([]string{"revoke"}, &out, &diag) != 0 || diag.Len() != 0 {
			t.Fatal("private revoke failed")
		}
		noSecrets(t, out.String())
	}
	waitHealth(t, 0, `"linked":false`, `"ha_credential":"accepted"`, `"snapshot_ready":true`, `"selected":true`, `"callback_backlog":0`)
	if checks.Load() != 2 || len(sim.Journal()) != 2 {
		t.Fatal("unexpected subscription or unit checks")
	}
	live <- simulator.Frame{Event: json.RawMessage(`{"c":{"sensor.wall_probe":{"+":{"a":{"unit_of_measurement":"private-marker"}}}}}`)}
	waitHealth(t, 1, `"fault":"incompatible_unit"`, `"selected":false`)
	live <- simulator.Frame{Event: json.RawMessage(`{"c":{"sensor.wall_probe":{"+":{"a":{"unit_of_measurement":"°C"}}}}}`)}
	waitHealth(t, 0, `"ready":true`)
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil || !marker("clean") {
		t.Fatal("unclean SIGTERM", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "state", "state.json"))
	if err != nil || !bytes.Contains(raw, []byte("studio-control")) {
		t.Fatal("approval missing")
	}
	// An ordinary SIGKILL during idle service preserves clean storage and restarts cleanly.
	cmd = startAdapter(t, path)
	waitHealth(t, 1, `"ha_credential":"rejected"`)
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil || !marker("clean") {
		t.Fatal("unexpected marker after idle SIGKILL")
	}
	// An interrupted revocation ("marker":"revoking") blocks startup without contacting HA.
	recData, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	revoking := bytes.Replace(recData, []byte(`"marker":"clean"`), []byte(`"marker":"revoking"`), 1)
	if err := os.WriteFile(record, revoking, 0o600); err != nil {
		t.Fatal(err)
	}
	before := calls.Load()
	command("serve", 1)
	command("serve", 1)
	if calls.Load() != before {
		t.Fatal("interrupted revocation contacted HA")
	}
	command("recover", 0)
	cmd = startAdapter(t, path)
	waitHealth(t, 1, `"linked":false`, `"fault":"ha_unavailable"`)
	// A failed live storage verification is terminal even if the state file returns.
	state := filepath.Join(dir, "state", "state.json")
	if err := os.Rename(state, state+".held"); err != nil {
		t.Fatal(err)
	}
	if run([]string{"revoke"}, io.Discard, io.Discard) != 1 {
		t.Fatal("acknowledged revocation on invalid storage")
	}
	if err := os.Rename(state+".held", state); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil || cmd.ProcessState.ExitCode() != 1 {
		t.Fatal("persistence fault did not terminate safely")
	}
}

func testPublic(t *testing.T, dir, addr string) {
	t.Helper()
	cert, err := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	client := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{ServerName: "test.example.org", RootCAs: roots, MinVersion: tls.VersionTLS12}}}
	defer client.CloseIdleConnections()
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"HEAD", "/v1.0", 200}, {"GET", "/healthz", 404}, {"POST", "/revoke", 404}, {"POST", "/link", 404}, {"GET", "/oauth/authorize?code=private-marker", 400},
	} {
		req, err := http.NewRequest(tc.method, "https://"+addr+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != tc.status || bytes.Contains(body, []byte("ha_")) {
			t.Errorf("%s returned %d", tc.path, res.StatusCode)
		}
	}
}
