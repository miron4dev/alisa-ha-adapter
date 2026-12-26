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

	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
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
		s := controlServer(func(context.Context) report { return report{Live: true, Ready: ready} }, func(context.Context) string { return <-pins }, func(context.Context) (oauth.DrainReport, error) {
			if ready {
				return oauth.DrainReport{}, nil
			}
			return oauth.DrainReport{}, storageFailure
		})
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
		if _, status, err := controlRequest(http.MethodPost, "/revoke?", 128); err != nil || status != http.StatusBadRequest {
			t.Fatal("revoke accepted query")
		}
		if err := Revoke(); (err == nil) != ready {
			t.Fatal("incorrect revoke status")
		}
		if _, status, err := controlRequest(http.MethodGet, "/link", 128); err != nil || status != http.StatusMethodNotAllowed {
			t.Fatal("link requires POST")
		}
		if _, status, err := controlRequest(http.MethodPost, "/link?unexpected", 128); err != nil || status != http.StatusBadRequest {
			t.Fatal("link accepted query parameters")
		}
		buf.Reset()
		// A rejected invocation must leave the first challenge untouched.
		if err := Link(&buf); err == nil || buf.Len() != 0 {
			t.Fatal("redirected link opened a window")
		}
		if pin, err := requestChallenge(); err != nil || string(pin) != "00123456" {
			t.Fatal("link did not preserve leading zeroes")
		}
		for range 3 {
			if pin, err := requestChallenge(); !errors.Is(err, errSocket) || len(pin) != 0 {
				t.Fatal("accepted an invalid or unavailable challenge")
			}
		}
		if err := s.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Fatal(err)
		}
		if !errors.Is(Revoke(), errSocket) {
			t.Fatal("revoke succeeded without server")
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

func TestLinkRefusesNonTerminals(t *testing.T) {
	t.Setenv("ALISA_HA_RUNTIME_DIR", "invalid")
	file, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	for _, out := range []*os.File{file, null, w} {
		if err := Link(out); err == nil || errors.Is(err, errRuntime) || errors.Is(err, errSocket) {
			t.Fatal("link reached private control with redirected stdout")
		}
	}
}

type fakeListener struct {
	conns chan net.Conn
}

func (f *fakeListener) Accept() (net.Conn, error) {
	c, ok := <-f.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}

func (f *fakeListener) Close() error   { return nil }
func (f *fakeListener) Addr() net.Addr { return &net.UnixAddr{Name: "fake", Net: "unix"} }

func TestControlListenerRejectsOverflowIteratively(t *testing.T) {
	raw := &fakeListener{conns: make(chan net.Conn, 64)}
	ln := &controlListener{Listener: raw, sem: make(chan struct{}, 2)}

	// Fill both slots.
	var held []net.Conn
	for range 2 {
		s, c := net.Pipe()
		t.Cleanup(func() { _ = c.Close() })
		raw.conns <- s
		conn, err := ln.Accept()
		if err != nil {
			t.Fatalf("Accept held: %v", err)
		}
		held = append(held, conn)
	}

	// Queue a burst of overflow connections, then close the listener; Accept
	// must drain and reject all of them in a loop without recursing, and admit
	// the next connection once a slot opens.
	const burst = 50
	clients := make([]net.Conn, 0, burst)
	for range burst {
		s, c := net.Pipe()
		clients = append(clients, c)
		t.Cleanup(func() { _ = c.Close() })
		raw.conns <- s
	}
	sNext, cNext := net.Pipe()
	t.Cleanup(func() { _ = cNext.Close() })

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	// Verify every overflow connection was closed by Accept before releasing a slot.
	buf := make([]byte, 1)
	for i, c := range clients {
		if _, err := c.Read(buf); err == nil {
			t.Fatalf("overflow client %d was not closed", i)
		}
	}

	// Release one slot and deliver one more connection; Accept must return it.
	if err := held[0].Close(); err != nil {
		t.Fatalf("close held[0]: %v", err)
	}
	raw.conns <- sNext
	got := <-accepted
	_ = got.Close()
	_ = held[1].Close()
}
