package config

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRedactedDiagnostics(t *testing.T) {
	dir, doc := fixture(t, "studio")
	cfg, err := Load(writeFile(t, filepath.Join(dir, "input.yaml"), []byte(doc)))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []any{cfg, *cfg, cfg.TLS, &cfg.TLS, cfg.HomeAssistant.Token} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if fmt.Sprintf(format, v) != "[redacted]" {
				t.Errorf("%T with %s did not redact the entire value", v, format)
			}
		}
		var buf bytes.Buffer
		for _, handler := range []slog.Handler{slog.NewTextHandler(&buf, nil), slog.NewJSONHandler(&buf, nil)} {
			buf.Reset()
			slog.New(handler).Info("configuration", "value", v)
			if !strings.Contains(buf.String(), "[redacted]") || strings.Contains(buf.String(), dir) || strings.Contains(buf.String(), "private-marker") || strings.Contains(buf.String(), "PrivateKey") {
				t.Errorf("%T not redacted by %T", v, handler)
			}
		}
	}
}

func TestSeparateCredentials(t *testing.T) {
	dir, doc := fixture(t, "household")
	if err := os.Symlink(filepath.Join(dir, "ha_token"), filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "copy"), []byte("private-marker-notify_token\n"))
	for _, tc := range []struct{ name, from, to string }{
		{"same path", "notify_token", "ha_token"},
		{"symlink", "oauth_client_secret", "alias"},
		{"same value", "oauth_client_secret", "copy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := replace(t, doc, "/"+tc.from, "/"+tc.to)
			_, err := Load(writeFile(t, filepath.Join(dir, "input.yaml"), []byte(input)))
			if err == nil || !strings.Contains(err.Error(), "distinct") || strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), "private-marker") {
				t.Errorf("expected a redacted credential separation error, got %v", err)
			}
		})
	}
}

func TestStorageIsolation(t *testing.T) {
	dir, doc := fixture(t, "studio")
	state, installation := filepath.Join(dir, "state"), filepath.Join(dir, "installation")
	if err := os.Mkdir(filepath.Join(state, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(state, alias); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "input.yaml")
	for _, tc := range []struct{ name, a, b string }{
		{"relative state", "state", installation},
		{"relative installation", state, "installation"},
		{"equal via symlink", state, alias},
		{"nested via symlink", state, alias + "/nested"},
		{"parent via symlink", alias + "/nested", state},
		{"file", path, installation},
		{"missing", state, dir + "/missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := strings.NewReplacer(state, tc.a, installation, tc.b).Replace(doc)
			_, err := Load(writeFile(t, path, []byte(input)))
			if err == nil || !strings.Contains(err.Error(), "_dir") || strings.Contains(err.Error(), dir) {
				t.Errorf("expected redacted storage error, got %v", err)
			}
		})
	}
	input := replace(t, doc, state, state+"//./")
	c, err := Load(writeFile(t, path, []byte(input)))
	if err != nil || c.StateDir != state {
		t.Errorf("failed to normalize distinct directories: %v", err)
	}
}

func TestStorageRechecksAtOpen(t *testing.T) {
	dir, doc := fixture(t, "studio")
	installation := filepath.Join(dir, "installation")
	cfg, err := Load(writeFile(t, filepath.Join(dir, "input.yaml"), []byte(doc)))
	if err != nil {
		t.Fatal(err)
	}
	state, record, err := cfg.OpenStorageDirs()
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	defer record.Close()
	if err := os.Rename(installation, installation+"-original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(cfg.StateDir, installation); err != nil {
		t.Fatal(err)
	}
	original, err := os.Stat(installation + "-original")
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := record.Stat("."); err != nil || !os.SameFile(opened, original) {
		t.Fatal("opened record directory followed a path replacement")
	}
	if _, _, err := cfg.OpenStorageDirs(); err != errStorageOverlap {
		t.Errorf("expected overlap after symlink replacement, got %v", err)
	}
}
