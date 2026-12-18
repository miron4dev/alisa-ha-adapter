package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHelp(t *testing.T) {
	for _, args := range [][]string{nil, {"help"}, {"-h"}, {"--help"}} {
		var stdout, stderr bytes.Buffer
		code := run(args, &stdout, &stderr)
		if code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), "Usage: alisa-ha-adapter") || !strings.Contains(stdout.String(), "version") {
			t.Errorf("run(%q) = %d, stdout %q, stderr %q", args, code, stdout.String(), stderr.String())
		}
	}
}

func TestVersion(t *testing.T) {
	for _, arg := range []string{"version", "--version"} {
		var stdout, stderr bytes.Buffer
		code := run([]string{arg}, &stdout, &stderr)
		if code != 0 || stderr.Len() != 0 || stdout.String() != "alisa-ha-adapter dev\n" {
			t.Errorf("run(%q) = %d, stdout %q, stderr %q", arg, code, stdout.String(), stderr.String())
		}
	}
	origVer, origCommit := version, commit
	defer func() { version, commit = origVer, origCommit }()
	version, commit = "1.0.0", "abcdef123456"
	var stdout, stderr bytes.Buffer
	if code := run([]string{"version"}, &stdout, &stderr); code != 0 || stdout.String() != "alisa-ha-adapter 1.0.0 (abcdef123456)\n" {
		t.Errorf("ldflags version: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{""}, {"unknown"}, {"--bad"}, {"serve"}, {"recover"}, {"recover", "--config", "x", "--yes"}, {"init"}, {"init", "--config", ""}, {"link", "extra"}, {"help", "extra"}, {"version", "extra"}} {
		var stdout, stderr bytes.Buffer
		code := run(args, &stdout, &stderr)
		if code != 2 || stdout.Len() != 0 || stderr.String() != "Invalid command or arguments.\n"+usage {
			t.Errorf("run(%q) = %d, stdout %q, stderr %q", args, code, stdout.String(), stderr.String())
		}
	}
}

func TestLocalFailureBeforeHA(t *testing.T) {
	var connections atomic.Int32
	ha := httptest.NewUnstartedServer(nil)
	ha.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	ha.StartTLS()
	defer ha.Close()
	data, err := os.ReadFile("../../examples/household.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "test.yaml")
	base := strings.NewReplacer("https://ha.example.org", ha.URL, "/run/secrets", dir, "/run/tls", dir).Replace(string(data))
	for _, cmd := range []string{"check", "serve", "init", "recover"} {
		for _, tc := range []struct{ doc, reason string }{
			{strings.Replace(base, "living-air", "living-heat", 1), "duplicate"},
			{strings.Replace(base, ha.URL, "https://private-marker@ha", 1), "home_assistant.url"},
			{base, "file"},
		} {
			if err := os.WriteFile(path, []byte(tc.doc), 0600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			code := run([]string{cmd, "--config", path}, &stdout, &stderr)
			if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), tc.reason) || strings.Contains(stderr.String(), "private-marker") {
				t.Errorf("%s returned %d, stdout %q, stderr %q", cmd, code, stdout.String(), stderr.String())
			}
		}
	}
	if connections.Load() != 0 {
		t.Errorf("local failures opened %d HA connections", connections.Load())
	}
}

// localInputs writes a complete synthetic environment so that only the
// device mapping decides whether local validation passes.
func localInputs(t *testing.T, example string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("ALISA_HA_RUNTIME_DIR", dir+"/runtime")
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"test.example.org"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"fullchain.pem":       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		"privkey.pem":         pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}),
		"ha_token":            []byte("synthetic-ha"),
		"notify_token":        []byte("synthetic-notify"),
		"oauth_client_secret": []byte("synthetic-oauth"),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"state", "installation", "runtime"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile("../../examples/" + example + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	return dir, strings.NewReplacer(
		"/run/tls/", dir+"/", "/run/secrets/", dir+"/",
		"/var/lib/alisa-ha-adapter", dir+"/state",
		"/var/lib/alisa-ha-installation", dir+"/installation",
	).Replace(string(data))
}

func TestDiscoveryPreflight(t *testing.T) {
	dir, base := localInputs(t, "household")
	path := filepath.Join(dir, "test.yaml")
	oversized := strings.Replace(base, "name: Room climate", "name: "+strings.Repeat("x", 5000), 1)
	for _, tc := range []struct{ cmd, doc, want string }{
		{"serve", base, "offline recovery"},
		{"recover", oversized, "discovery response could exceed"},
		{"init", oversized, "discovery response could exceed"},
		{"serve", oversized, "discovery response could exceed"},
		{"check", oversized, "discovery response could exceed"},
	} {
		if err := os.WriteFile(path, []byte(tc.doc), 0600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := run([]string{tc.cmd, "--config", path}, &stdout, &stderr)
		if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), tc.want) || strings.Contains(stderr.String(), "xxx") {
			t.Errorf("%s returned %d, stdout %q, stderr %q", tc.cmd, code, stdout.String(), stderr.String())
		}
	}
}

func TestOfflineCommands(t *testing.T) {
	var connections atomic.Int32
	ha := httptest.NewUnstartedServer(nil)
	ha.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	ha.StartTLS()
	defer ha.Close()
	dir, base := localInputs(t, "studio")
	path := filepath.Join(dir, "input.yaml")
	if err := os.WriteFile(path, []byte(strings.Replace(base, "https://ha.example.org", ha.URL, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		command string
		code    int
		message string
	}{
		{"init", 0, "unlinked"},
		{"init", 1, "empty"},
	} {
		var out, diag bytes.Buffer
		code := run([]string{tc.command, "--config", path}, &out, &diag)
		report := out.String() + diag.String()
		if code != tc.code || !strings.Contains(report, tc.message) || strings.Contains(report, dir) || strings.Contains(report, "synthetic-") || (code == 0 && diag.Len() != 0) || (code != 0 && out.Len() != 0) {
			t.Errorf("%s returned %d, stdout %q, stderr %q", tc.command, code, out.String(), diag.String())
		}
	}
	read := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name, name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	state, record := read("state"), read("installation")
	for _, input := range []string{"", "yes\n", "RECOVER", "recover\n", "RECOVER now\n", strings.Repeat("x", 1024)} {
		var out, diag bytes.Buffer
		code := runWithInput([]string{"recover", "--config", path}, strings.NewReader(input), &out, &diag)
		if code != 1 || out.Len() != 0 || !strings.Contains(diag.String(), "cancelled") ||
			state != read("state") || record != read("installation") {
			t.Fatal("reset without explicit confirmation")
		}
	}
	for _, name := range []string{"state", "installation"} {
		if err := os.WriteFile(filepath.Join(dir, name, name+".json"), []byte("private-marker"), 0600); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			var out, diag bytes.Buffer
			code := run([]string{"serve", "--config", path}, &out, &diag)
			if code != 1 || out.Len() != 0 || !strings.Contains(diag.String(), "offline recovery") ||
				strings.Contains(diag.String(), "private-marker") || read(name) != "private-marker" {
				t.Fatal("corrupt store accepted, modified or leaked")
			}
		}
		var out, diag bytes.Buffer
		code := runWithInput([]string{"recover", "--config", path}, strings.NewReader("RECOVER\n"), &out, &diag)
		if code != 0 || !strings.Contains(out.String(), "unlinked") || !strings.Contains(diag.String(), "RECOVER") ||
			strings.Contains(out.String()+diag.String(), "private-marker") || state == read("state") ||
			record == read("installation") || !strings.Contains(read("installation"), `"marker":"clean"`) {
			t.Fatal("offline reset did not produce fresh clean storage")
		}
		state, record = read("state"), read("installation")
	}
	if connections.Load() != 0 {
		t.Fatal("offline preflight contacted HA")
	}
	for _, name := range []string{"state", "installation"} {
		data, err := os.ReadFile(filepath.Join(dir, name, name+".json"))
		if err != nil || bytes.Contains(data, []byte("synthetic-")) || bytes.Contains(data, []byte("climate.zone_7")) {
			t.Fatal("missing record or private input persisted")
		}
	}
}

func TestLinkRequiresTerminalBeforeDial(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ALISA_HA_RUNTIME_DIR", dir)
	var out, diag bytes.Buffer
	if run([]string{"link"}, &out, &diag) != 1 || out.Len() != 0 || !strings.Contains(diag.String(), "terminal") {
		t.Fatal("link must refuse redirected output before contacting the socket")
	}
}
