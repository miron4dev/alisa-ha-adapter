// Package yandex bounds public HTTPS traffic before handing it to OAuth
// and device handlers. Local controls belong on a separate listener.
package yandex

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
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
	requests *budget
	links    linkLimits
	next     http.Handler
	log      *slog.Logger
}

func newHandler(next http.Handler, logger *slog.Logger) *handler {
	return &handler{requests: newBudget(32), next: next, log: logger}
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
		status := out.status
		if status == 0 {
			status = 500
		}
		h.log.Info("public request", "route", path, "request_id", id, "status", status, "duration", time.Since(start))
	}()
	if path == "/oauth/authorize" {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
	}
	if strings.HasPrefix(path, "/oauth/") {
		w.Header().Set("Cache-Control", "no-store")
	}

	peer, err := peerIP(r.RemoteAddr)
	if err != nil {
		out.reject(r, 400)
		return
	}
	if status := h.requests.acquire(peer); status != 0 {
		out.reject(r, status)
		return
	}
	defer h.requests.release(peer)
	if len(allow) == 0 {
		out.reject(r, 404)
		return
	}
	if !slices.Contains(allow, r.Method) {
		w.Header().Set("Allow", strings.Join(allow, ", "))
		out.reject(r, 405)
		return
	}
	user := strings.HasPrefix(path, "/v1.0/user/")
	if !validMetadata(r, user) {
		out.reject(r, 400)
		return
	}
	if strings.HasPrefix(path, "/oauth/") && !h.links.allow(peer, path, start) {
		out.reject(r, 429)
		return
	}
	if user {
		id = logID(r.Header.Get("X-Request-Id"))
		ctx, cancel := context.WithDeadline(r.Context(), start.Add(2*time.Second))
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
	h.next.ServeHTTP(out, r)
	if out.status == 0 {
		out.status = 200
	}
}

// Preserve ordinary correlation IDs. Fingerprint free-form values so
// credentials or URLs pasted into this header cannot appear in logs.
var plainID = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

func logID(id string) string {
	if plainID.MatchString(id) {
		return id
	}
	digest := sha256.Sum256([]byte(id))
	return "sha256:" + hex.EncodeToString(digest[:])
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
	w.WriteHeader(status)
}
