package yandex

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/miron4dev/alisa-ha-adapter/internal/peeraddr"
)

const (
	queryPath  = "/v1.0/user/devices/query"
	actionPath = "/v1.0/user/devices/action"
	maxHeaders = 16 << 10
	maxFields  = 64
)

var methods = map[string][]string{
	"/v1.0":              {"HEAD"},
	"/v1.0/":             {"HEAD"},
	"/v1.0/user/unlink":  {"POST"},
	"/v1.0/user/devices": {"GET"},
	queryPath:            {"POST"},
	actionPath:           {"POST"},
	"/oauth/authorize":   {"GET", "POST"},
	"/oauth/token":       {"POST"},
}

type handler struct {
	actions  sync.WaitGroup
	requests *budget
	links    linkLimits
	next     http.Handler
	log      *slog.Logger
	logKey   [32]byte
}

func newHandler(next http.Handler, logger *slog.Logger) *handler {
	h := &handler{requests: newBudget(32), next: next, log: logger}
	_, _ = rand.Read(h.logKey[:])
	return h
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	path := r.URL.EscapedPath()
	allow := methods[path]
	if len(allow) == 0 {
		path = "unknown"
	}
	out := &response{ResponseWriter: w}
	var id string
	defer func() {
		if recover() != nil {
			// Never log panic values or stack frames: they can carry tokens or payloads.
			h.log.Error("public_panic", "route", path, "request_id", id)
			if out.status == 0 {
				out.reject(r, http.StatusInternalServerError)
			}
		}
		status := out.status
		if status == 0 {
			status = http.StatusInternalServerError
		}
		h.log.Info("public request", "route", path, "request_id", id, "status", status, "duration", time.Since(start))
	}()
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if path == "/oauth/authorize" {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
	}
	if path == "/oauth/token" {
		w.Header().Set("Pragma", "no-cache")
	}
	user := strings.HasPrefix(path, "/v1.0/user/")
	if user || strings.HasPrefix(path, "/oauth/") {
		w.Header().Set("Cache-Control", "no-store")
	}

	peer, err := peeraddr.Key(r.RemoteAddr)
	if err != nil {
		out.reject(r, 400)
		return
	}
	if status := h.requests.acquire(peer); status != 0 {
		out.reject(r, status)
		return
	}
	release := func() { h.requests.release(peer) }
	defer func() {
		if release != nil {
			release()
		}
	}()
	if len(allow) == 0 {
		out.reject(r, 404)
		return
	}
	if !slices.Contains(allow, r.Method) {
		w.Header().Set("Allow", strings.Join(allow, ", "))
		out.reject(r, 405)
		return
	}
	if !validMetadata(r, user) {
		out.reject(r, 400)
		return
	}
	if strings.HasPrefix(path, "/oauth/") && !h.links.allow(peer, path, start) {
		out.reject(r, 429)
		return
	}
	if user {
		id = h.logID(r.Header.Get("X-Request-Id"))
		ctx, cancel := context.WithDeadline(context.WithValue(r.Context(), logIDKey{}, id), start.Add(2*time.Second))
		defer cancel()
		r = r.WithContext(ctx)
	}
	if !validBody(w, r) || r.Context().Err() != nil {
		out.reject(r, 400)
		return
	}
	if r.Method == http.MethodHead {
		out.WriteHeader(200)
		return
	}
	if path == actionPath {
		// Transfer the existing peer and global slot to the worker. A slow
		// disk must not let successive HTTP timeouts admit unbounded work.
		finish := release
		release = nil
		h.serveAction(out, r, id, finish)
		return
	}
	h.next.ServeHTTP(out, r)
	if out.status == 0 {
		out.status = 200
	}
}

// Even short numeric IDs can be credentials. A server-local key allows
// correlation without exposing the ID or enabling offline code guessing.
func (h *handler) logID(id string) string {
	mac := hmac.New(sha256.New, h.logKey[:])
	mac.Write([]byte(id))
	return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
}

type logIDKey struct{}

// LogID returns the keyed request ID hash from the public request log. It is
// empty outside this server's user routes.
func LogID(ctx context.Context) string {
	id, _ := ctx.Value(logIDKey{}).(string)
	return id
}

func validMetadata(r *http.Request, user bool) bool {
	size, fields := len(r.RequestURI), 0
	if r.Host != "" {
		size += len("Host") + len(r.Host)
		fields++
	}
	for k, values := range r.Header {
		fields += len(values)
		for _, v := range values {
			size += len(k) + len(v)
		}
	}
	if size > maxHeaders || fields > maxFields {
		return false
	}
	auth := r.Header.Values("Authorization")
	if len(auth) > 1 || len(auth) == 1 && (strings.Contains(auth[0], ",") || len(strings.Fields(auth[0])) > 2) {
		return false
	}
	ids := r.Header.Values("X-Request-Id")
	if len(ids) == 0 {
		return !user
	}
	id := ids[0]
	return len(ids) == 1 && len(id) <= 128 && utf8.ValidString(id) &&
		strings.TrimSpace(id) != "" && !strings.Contains(id, ",") && !strings.ContainsFunc(id, unicode.IsControl)
}

type response struct {
	http.ResponseWriter
	status int
}

func (w *response) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *response) WriteHeader(status int) {
	if w.status == 0 && status >= 200 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *response) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	return w.ResponseWriter.Write(data)
}

func (w *response) reject(r *http.Request, status int) {
	// Do not wait to drain a rejected HTTP/1 upload for keep-alive.
	if r.ProtoMajor == 1 && r.Body != http.NoBody {
		w.Header().Set("Connection", "close")
		_ = http.NewResponseController(w).SetReadDeadline(time.Now())
	}
	if r.URL.EscapedPath() == "/oauth/token" && r.Method == http.MethodPost {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status == 400 {
			_, _ = w.Write([]byte(`{"error":"invalid_request"}`))
		} else {
			_, _ = w.Write([]byte(`{"error":"temporarily_unavailable"}`))
		}
		return
	}
	w.WriteHeader(status)
}
