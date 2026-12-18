package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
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
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("ALISA_HA_RUNTIME_DIR", dir)
	return dir
}

func TestControl(t *testing.T) {
	dir := runtimeDir(t)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := openControl(); !errors.Is(err, errRuntime) {
		t.Fatal("accepted shared directory")
	}
	if _, err := Health(new(bytes.Buffer)); !errors.Is(err, errRuntime) {
		t.Fatalf("expected errRuntime from Health on shared dir, got %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "control.sock")
	lock, err := lockControl()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Close() }()
	if _, err := lockControl(); !errors.Is(err, errSocket) {
		t.Fatal("second server admitted")
	}
	if err := os.Symlink(filepath.Join(dir, "other"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := lock.listen(t.Context()); !errors.Is(err, errSocket) {
		t.Fatal("replaced a symlink")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	for _, ready := range []bool{false, true} {
		pins := make(chan string, 4)
		for _, value := range []string{"00123456", "bad-code", "00123456extra", ""} {
			pins <- value
		}
		close(pins)
		s := controlServer(func(context.Context) report { return report{Live: true, Ready: ready} }, func() string { return <-pins })
		ln, err := lock.listen(t.Context())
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
		if _, status, err := controlRequest(http.MethodGet, "/link", 128); err != nil || status != http.StatusMethodNotAllowed {
			t.Fatal("link requires POST")
		}
		if _, status, err := controlRequest(http.MethodPost, "/link?unexpected", 128); err != nil || status != http.StatusBadRequest {
			t.Fatal("link accepted query parameters")
		}
		buf.Reset()
		if err := Link(&buf); err != nil || buf.String() != "00123456\n" {
			t.Fatal("link did not preserve leading zeroes")
		}
		buf.Reset()
		for range 3 {
			if err := Link(&buf); !errors.Is(err, errSocket) || buf.Len() != 0 {
				t.Fatal("printed an invalid or unavailable challenge")
			}
		}
		if err := s.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Fatal(err)
		}
		if _, err := Health(&buf); !errors.Is(err, errSocket) {
			t.Fatal("socket survived shutdown")
		}
	}
}

func TestControlDirectoryReplacement(t *testing.T) {
	for _, scenario := range []string{"shared", "private", "after_bind"} {
		t.Run(scenario, func(t *testing.T) {
			dir := runtimeDir(t)
			lock, err := lockControl()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = lock.Close() }()
			moved := dir + ".moved"
			var listener net.Listener
			if scenario == "after_bind" {
				listener, err = lock.listen(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = listener.Close() }()
			}
			if err := os.Rename(dir, moved); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(moved) })
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if scenario == "after_bind" {
				if err := os.WriteFile(filepath.Join(dir, "control.sock"), []byte("keep"), 0o600); err != nil {
					t.Fatal(err)
				}
				_ = listener.Close()
				if _, err := os.Lstat(filepath.Join(moved, "control.sock")); !os.IsNotExist(err) {
					t.Error("original socket survived close")
				}
				data, err := os.ReadFile(filepath.Join(dir, "control.sock"))
				if err != nil || string(data) != "keep" {
					t.Error("cleanup changed the replacement")
				}
				return
			}
			if scenario == "shared" {
				if err := os.Chmod(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if ln, err := lock.listen(t.Context()); !errors.Is(err, errRuntime) {
				if ln != nil {
					_ = ln.Close()
				}
				t.Fatal("bound a socket after directory replacement")
			}
			if _, err := os.Lstat(filepath.Join(dir, "control.sock")); !os.IsNotExist(err) {
				t.Fatal("replacement received socket")
			}
		})
	}
}
