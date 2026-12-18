//go:build unix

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

const controlSocketName = "control.sock"

var (
	errRuntime = errors.New("private runtime directory must be absolute, owned by this user and mode 0700")
	errSocket  = errors.New("private control socket unavailable")
)

type controlDir struct {
	dir  string
	root *os.Root
	lock *os.File
}

func runtimeDirPath() string {
	if dir := os.Getenv("ALISA_HA_RUNTIME_DIR"); dir != "" {
		return filepath.Clean(dir)
	}
	return "/run/alisa-ha-adapter"
}

func openControl() (*controlDir, error) {
	dir := runtimeDirPath()
	if !filepath.IsAbs(dir) {
		return nil, errRuntime
	}
	info, err := os.Lstat(dir) //nolint:gosec // Runtime directory path is validated as absolute, owner-only 0700, and non-symlink.
	if err != nil || !privateDir(info) {
		return nil, errRuntime
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errRuntime
	}
	f, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, errRuntime
	}
	d := &controlDir{dir: dir, root: root, lock: f}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !d.valid() {
		_ = d.Close()
		return nil, errRuntime
	}
	return d, nil
}

func (d *controlDir) Close() error {
	var err error
	if d.lock != nil {
		err = d.lock.Close()
	}
	if d.root != nil {
		err = errors.Join(err, d.root.Close())
	}
	return err
}

func privateDir(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode() == os.ModeDir|0o700 && int(stat.Uid) == os.Geteuid()
}

func (d *controlDir) valid() bool {
	opened, err := d.lock.Stat()
	if err != nil || !privateDir(opened) {
		return false
	}
	current, err := os.Lstat(d.dir)
	return err == nil && os.SameFile(opened, current)
}

func (d *controlDir) socketPath() string { return filepath.Join(d.dir, controlSocketName) }

// Hold the lock until the listener closes, including stale socket cleanup.
func lockControl() (*controlDir, error) {
	d, err := openControl()
	if err != nil {
		return nil, err
	}
	if syscall.Flock(int(d.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		_ = d.Close()
		return nil, errSocket
	}
	return d, nil
}

// controlListener unlinks the socket through the original os.Root directory
// descriptor on Close, so replacing the directory path never unlinks another
// directory's file.
type controlListener struct {
	net.Listener
	root *os.Root
}

func (l *controlListener) Close() error {
	err := l.Listener.Close()
	if removeErr := l.root.Remove(controlSocketName); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
		err = errors.Join(err, removeErr)
	}
	return err
}

func (d *controlDir) listen(ctx context.Context) (net.Listener, error) {
	if !d.valid() {
		return nil, errRuntime
	}
	info, err := d.root.Lstat(controlSocketName)
	if err == nil {
		if info.Mode()&os.ModeSocket == 0 || d.root.Remove(controlSocketName) != nil {
			return nil, errSocket
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errSocket
	}
	path := d.socketPath()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "unix", path)
	if err != nil {
		return nil, errSocket
	}
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	if os.Chmod(path, 0o600) != nil || !d.valid() {
		_ = ln.Close()
		_ = d.root.Remove(controlSocketName)
		return nil, errSocket
	}
	return &controlListener{Listener: ln, root: d.root}, nil
}

func dialControl(ctx context.Context, _, _ string) (net.Conn, error) {
	d, err := openControl()
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	info, err := d.root.Lstat(controlSocketName)
	if err != nil {
		return nil, errSocket
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode() != os.ModeSocket|0o600 || int(stat.Uid) != os.Geteuid() {
		return nil, errSocket
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", d.socketPath())
	if err != nil {
		return nil, errSocket
	}
	if !d.valid() {
		_ = conn.Close()
		return nil, errRuntime
	}
	return conn, nil
}

func controlServer(health func(context.Context) report) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		h := health(r.Context())
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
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
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/healthz", http.NoBody)
	if err != nil {
		return false, errSocket
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		if errors.Is(err, errRuntime) {
			return false, errRuntime
		}
		return false, errSocket
	}
	defer func() { _ = resp.Body.Close() }()
	var h report
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil || json.Unmarshal(body, &h) != nil || !h.Live ||
		(h.Ready && resp.StatusCode != 200) || (!h.Ready && resp.StatusCode != 503) {
		return false, errSocket
	}
	return h.Ready, json.NewEncoder(out).Encode(h)
}
