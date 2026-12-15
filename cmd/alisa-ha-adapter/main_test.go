package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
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
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{""}, {"unknown"}, {"--bad"}, {"serve"}, {"help", "extra"}, {"version", "extra"}} {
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
	for _, cmd := range []string{"check", "serve"} {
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
