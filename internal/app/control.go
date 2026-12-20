//go:build unix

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
	"regexp"
	"syscall"
	"time"
	"unsafe"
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

func controlServer(health func(context.Context) report, openWindow func(context.Context) string, revoke func(context.Context) error) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /revoke", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.ContentLength != 0 || r.URL.RawQuery != "" || r.URL.ForceQuery {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if err := revoke(r.Context()); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /link", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if r.ContentLength != 0 || r.URL.RawQuery != "" || r.URL.ForceQuery {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		pin := openWindow(r.Context())
		if pin == "" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, pin)
	})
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

func controlRequest(method, path string, limit int64) ([]byte, int, error) {
	transport := &http.Transport{
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 4096,
		DialContext:            dialControl,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, http.NoBody)
	if err != nil {
		return nil, 0, errSocket
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		if errors.Is(err, errRuntime) {
			return nil, 0, errRuntime
		}
		return nil, 0, errSocket
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(body)) > limit {
		return nil, 0, errSocket
	}
	return body, resp.StatusCode, nil
}

// Revoke contacts only the owner-only Unix socket of the running adapter.
func Revoke() error {
	_, status, err := controlRequest(http.MethodPost, "/revoke", 0)
	if err != nil {
		return err
	}
	if status != http.StatusNoContent {
		return errors.New("revocation not confirmed; check storage and offline recovery procedure")
	}
	return nil
}

// Health uses only the local socket, without loading config or opening storage.
func Health(out io.Writer) (bool, error) {
	body, status, err := controlRequest(http.MethodGet, "/healthz", 2<<20)
	if err != nil {
		return false, err
	}
	var h report
	if json.Unmarshal(body, &h) != nil || !h.Live || (h.Ready && status != 200) || (!h.Ready && status != 503) {
		return false, errSocket
	}
	return h.Ready, json.NewEncoder(out).Encode(h)
}

var challengePattern = regexp.MustCompile(`^[0-9]{8}$`)

// A character device check alone accepts /dev/null. Query the terminal
// driver without changing its state. Keep the descriptor open during ioctl.
func isTerminal(out io.Writer) bool {
	f, ok := out.(*os.File)
	if !ok || f == nil {
		return false
	}
	conn, err := f.SyscallConn()
	if err != nil {
		return false
	}
	var terminal bool
	err = conn.Control(func(fd uintptr) {
		// struct winsize has four unsigned short fields on Linux and BSD.
		var size [4]uint16
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCGWINSZ, uintptr(unsafe.Pointer(&size))) // #nosec G103 -- ioctl writes one winsize synchronously into this fixed-size buffer.
		terminal = errno == 0
	})
	return err == nil && terminal
}

// Link checks the destination before it can replace an existing window.
func Link(out io.Writer) error {
	if !isTerminal(out) {
		return errors.New("link requires a terminal on stdout")
	}
	pin, err := requestChallenge()
	if err != nil {
		return err
	}
	if _, err := out.Write(append(pin, '\n')); err != nil {
		return errors.New("could not print pairing code")
	}
	return nil
}

func requestChallenge() ([]byte, error) {
	body, status, err := controlRequest(http.MethodPost, "/link", 8)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK || !challengePattern.Match(body) {
		return nil, errSocket
	}
	return body, nil
}
