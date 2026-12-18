// Package app composes the running adapter and its private operator interface.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

var (
	errRuntime = errors.New("private runtime directory must be absolute, owned by this user and mode 0700")
	errSocket  = errors.New("private control socket unavailable")
)

type controlDir struct {
	*os.File
	anchor string
}

func openControl() (*controlDir, error) {
	dir := os.Getenv("ALISA_HA_RUNTIME_DIR")
	if dir == "" {
		dir = "/run/alisa-ha-adapter"
	}
	dir = filepath.Clean(dir)
	info, err := os.Lstat(dir)
	if err != nil || !filepath.IsAbs(dir) || !privateDir(info) {
		return nil, errRuntime
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errRuntime
	}
	// Unix bind and connect take paths, not directory descriptors. Address
	// the open directory by identity, including for automatic unlink on Close.
	d := &controlDir{File: f, anchor: fmt.Sprintf("/proc/self/fd/%d", f.Fd())}
	if runtime.GOOS == "darwin" {
		stat := info.Sys().(*syscall.Stat_t)
		d.anchor = fmt.Sprintf("/.vol/%d/%d", stat.Dev, stat.Ino)
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !d.valid() {
		f.Close()
		return nil, errRuntime
	}
	return d, nil
}

func privateDir(info os.FileInfo) bool {
	return info.Mode() == os.ModeDir|0700 && int(info.Sys().(*syscall.Stat_t).Uid) == os.Geteuid()
}

func (d *controlDir) valid() bool {
	opened, err := d.Stat()
	if err != nil || !privateDir(opened) {
		return false
	}
	current, err := os.Lstat(d.Name())
	if err != nil || !os.SameFile(opened, current) {
		return false
	}
	anchored, err := os.Stat(d.anchor)
	return err == nil && os.SameFile(opened, anchored)
}

func (d *controlDir) socket() string { return filepath.Join(d.anchor, "control.sock") }

// Hold the lock until the listener closes, including stale socket cleanup.
func lockControl() (*controlDir, error) {
	d, err := openControl()
	if err != nil {
		return nil, err
	}
	if syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		d.Close()
		return nil, errSocket
	}
	return d, nil
}

func (d *controlDir) listen() (net.Listener, error) {
	if !d.valid() {
		return nil, errRuntime
	}
	path := d.socket()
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
	if os.Chmod(path, 0600) != nil || !d.valid() {
		ln.Close()
		return nil, errSocket
	}
	return ln, nil
}

func dialControl(ctx context.Context, _, _ string) (net.Conn, error) {
	d, err := openControl()
	if err != nil {
		return nil, err
	}
	defer d.Close()
	path := d.socket()
	info, err := os.Lstat(path)
	if err != nil || info.Mode() != os.ModeSocket|0600 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, errSocket
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, errSocket
	}
	if !d.valid() {
		conn.Close()
		return nil, errRuntime
	}
	return conn, nil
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
	transport := &http.Transport{
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 4096,
		DialContext:            dialControl,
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
