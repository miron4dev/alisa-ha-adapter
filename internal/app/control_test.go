package app

import (
	"bytes"
	"encoding/json"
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
	t.Cleanup(func() { os.RemoveAll(dir) })
	t.Setenv("ALISA_HA_RUNTIME_DIR", dir)
	return dir
}

func TestControl(t *testing.T) {
	dir := runtimeDir(t)
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := openControl(); err != errRuntime {
		t.Fatal("accepted shared directory")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "control.sock")
	lock, err := lockControl()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if _, err := lockControl(); err != errSocket {
		t.Fatal("second server admitted")
	}
	if err := os.Symlink(filepath.Join(dir, "other"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := lock.listen(); err != errSocket {
		t.Fatal("replaced a symlink")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	for _, ready := range []bool{false, true} {
		s := controlServer(func() report { return report{Live: true, Ready: ready} })
		ln, err := lock.listen()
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

func TestControlDirectoryReplacement(t *testing.T) {
	for _, scenario := range []string{"shared", "private", "after_bind"} {
		t.Run(scenario, func(t *testing.T) {
			dir := runtimeDir(t)
			lock, err := lockControl()
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close()
			moved := dir + ".moved"
			var listener net.Listener
			if scenario == "after_bind" {
				listener, err = lock.listen()
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
			}
			if err := os.Rename(dir, moved); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(moved) })
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if scenario == "after_bind" {
				if err := os.WriteFile(filepath.Join(dir, "control.sock"), []byte("keep"), 0600); err != nil {
					t.Fatal(err)
				}
				listener.Close()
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
				if err := os.Chmod(dir, 0755); err != nil {
					t.Fatal(err)
				}
			}
			if ln, err := lock.listen(); err != errRuntime {
				if ln != nil {
					ln.Close()
				}
				t.Fatal("bound a socket after directory replacement")
			}
			if _, err := os.Lstat(filepath.Join(dir, "control.sock")); !os.IsNotExist(err) {
				t.Fatal("replacement received socket")
			}
		})
	}
}
