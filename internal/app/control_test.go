package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func runtimeDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "mir37-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	t.Setenv("ALISA_HA_RUNTIME_DIR", dir)
	return dir
}

func TestControl(t *testing.T) {
	dir := runtimeDir(t)
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := controlPath(); err != errRuntime {
		t.Fatal("accepted shared directory")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path, err := controlPath()
	if err != nil {
		t.Fatal(err)
	}
	lock, err := lockControl(path)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if _, err := lockControl(path); err != errSocket {
		t.Fatal("second server admitted")
	}
	if err := os.Symlink(filepath.Join(dir, "other"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := listenControl(path); err != errSocket {
		t.Fatal("replaced a symlink")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	for _, ready := range []bool{false, true} {
		s := controlServer(func() report { return report{Live: true, Ready: ready} })
		ln, err := listenControl(path)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- s.Serve(ln) }()
		var buf bytes.Buffer
		ok, err := Health(&buf)
		var h report
		if err != nil || ok != ready || json.Unmarshal(buf.Bytes(), &h) != nil || h.Ready != ready {
			t.Errorf("health ready=%v: %v %s", ok, err, buf.String())
		}
		if err := s.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != http.ErrServerClosed {
			t.Fatal(err)
		}
		if _, err := Health(&buf); err != errSocket {
			t.Fatal("socket survived shutdown")
		}
	}
}
