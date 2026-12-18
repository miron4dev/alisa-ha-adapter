// Package app composes the running adapter and its private operator interface.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

var (
	errRuntime = errors.New("private runtime directory must be absolute, owned by this user and mode 0700")
	errSocket  = errors.New("private control socket unavailable")
)

func controlPath() (string, error) {
	dir := os.Getenv("ALISA_HA_RUNTIME_DIR")
	if dir == "" {
		dir = "/run/alisa-ha-adapter"
	}
	dir = filepath.Clean(dir)
	info, err := os.Lstat(dir)
	if err != nil || !filepath.IsAbs(dir) || info.Mode() != os.ModeDir|0700 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return "", errRuntime
	}
	return filepath.Join(dir, "control.sock"), nil
}

// Lock the private directory before removing a stale socket after recovery.
// Another installation using the same runtime directory must not lose control.
func lockControl(path string) (*os.File, error) {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return nil, errRuntime
	}
	if syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		dir.Close()
		return nil, errSocket
	}
	return dir, nil
}

func listenControl(path string) (net.Listener, error) {
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSocket == 0 || os.Remove(path) != nil {
			return nil, errSocket
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errSocket
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, errSocket
	}
	if os.Chmod(path, 0600) != nil {
		ln.Close()
		return nil, errSocket
	}
	return ln, nil
}

func controlServer(health func() report) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		h := health()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if !h.Ready {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_ = json.NewEncoder(w).Encode(h)
	})
	return &http.Server{
		Handler: mux, ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second,
		IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4096,
		ErrorLog: log.New(io.Discard, "", 0),
	}
}

// Health uses only the local socket, without loading config or opening storage.
func Health(out io.Writer) (bool, error) {
	path, err := controlPath()
	if err != nil {
		return false, err
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode() != os.ModeSocket|0600 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return false, errSocket
	}
	transport := &http.Transport{
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 4096,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/healthz", nil)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return false, errSocket
	}
	defer resp.Body.Close()
	var h report
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil || json.Unmarshal(body, &h) != nil || !h.Live ||
		(h.Ready && resp.StatusCode != 200) || (!h.Ready && resp.StatusCode != 503) {
		return false, errSocket
	}
	return h.Ready, json.NewEncoder(out).Encode(h)
}
