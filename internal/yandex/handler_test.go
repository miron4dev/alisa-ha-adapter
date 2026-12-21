package yandex

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	discovery  = "/v1.0/user/devices"
	query      = discovery + "/query"
	action     = discovery + "/action"
	validQuery = `{"devices":[{"id":"test"}]}`
	capability = `{"type":"range","state":{"instance":"temperature","value":21}}`
	target     = `{"id":"test","capabilities":[` + capability + `]}`
)

func request(method, path, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if strings.HasPrefix(path, "/v1.0/user/") {
		r.Header.Set("X-Request-Id", "sample-42")
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	return r
}

func rejectHandler(t *testing.T) http.Handler {
	return newHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unexpected dispatch") }), slog.New(slog.DiscardHandler))
}

func TestPublicRoutes(t *testing.T) {
	h := rejectHandler(t)
	for _, tc := range []struct {
		method, path string
		want         int
		allow        string
	}{
		{"HEAD", "/v1.0", 200, ""}, {"HEAD", "/v1.0/", 200, ""},
		{"GET", "/v1.0", 405, "HEAD"}, {"GET", "/v1.0/", 405, "HEAD"},
		{"HEAD", discovery, 405, "GET"}, {"GET", action, 405, "POST"},
		{"DELETE", "/oauth/authorize", 405, "GET, POST"}, {"GET", "/oauth/token", 405, "POST"},
		{"GET", "/healthz", 404, ""}, {"POST", "/revoke", 404, ""}, {"POST", "/link", 404, ""},
		{"HEAD", "//v1.0", 404, ""}, {"HEAD", "/v1.0%2f", 404, ""}, {"GET", discovery + "/", 404, ""},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(tc.method, tc.path, ""))
		if w.Code != tc.want || w.Header().Get("Allow") != tc.allow || w.Header().Get("Location") != "" || w.Body.Len() != 0 {
			t.Errorf("%s %s: %d %v %q", tc.method, tc.path, w.Code, w.Header(), w.Body.String())
		}
	}
}

func TestDispatch(t *testing.T) {
	for _, tc := range []struct{ method, path, body string }{
		{"GET", discovery, ""}, {"POST", "/v1.0/user/unlink", ""},
		{"POST", query, validQuery + strings.Repeat(" ", 65536-len(validQuery))},
		{"POST", action, `{"payload":{"devices":[` + target + `]}}`},
		{"GET", "/oauth/authorize?state=synthetic", ""}, {"POST", "/oauth/authorize", "code=synthetic"}, {"POST", "/oauth/token", "grant_type=refresh_token"},
	} {
		h := newHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			data, err := io.ReadAll(r.Body)
			if err != nil || string(data) != tc.body {
				t.Error("lost request body")
			}
			if strings.HasPrefix(tc.path, "/v1.0") {
				deadline, ok := r.Context().Deadline()
				if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 2*time.Second {
					t.Error("missing shared device budget")
				}
			}
			w.WriteHeader(204)
		}), slog.New(slog.DiscardHandler))
		r := request(tc.method, tc.path, tc.body)
		if strings.HasPrefix(tc.path, "/oauth") && tc.method == "POST" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 204 {
			t.Errorf("%s %s: %d", tc.method, tc.path, w.Code)
		}
		if w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("missing nosniff header: %v", w.Header())
		}
	}
}

func TestPanicRecoverySanitizesLogs(t *testing.T) {
	var logs bytes.Buffer
	h := newHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("secret-token-value-must-not-appear")
	}), slog.New(slog.NewJSONHandler(&logs, nil)))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request("GET", discovery, ""))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("got status %d, want 500", w.Code)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers on /v1.0/user/*: %v", w.Header())
	}
	out := logs.String()
	if !strings.Contains(out, `"msg":"public_panic"`) {
		t.Fatalf("missing public_panic log: %s", out)
	}
	if strings.Contains(out, "secret-token-value-must-not-appear") {
		t.Fatalf("panic value leaked into logs: %s", out)
	}
}

func TestDistinctCapabilitiesOnOneDevice(t *testing.T) {
	body := `{"payload":{"devices":[{"id":"test","capabilities":[` + capability + "," + strings.Replace(capability, "temperature", "humidity", 1) + `]}]}}`
	if devices := DecodeActions([]byte(body)); len(devices) != 1 || len(devices[0].Capabilities) != 2 {
		t.Fatal("distinct targets rejected")
	}
}

func TestInvalidInputNeverDispatched(t *testing.T) {
	h := rejectHandler(t)
	check := func(r *http.Request) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 400 {
			t.Errorf("%s: got %d", r.URL.Path, w.Code)
		}
	}
	for _, ids := range [][]string{nil, {""}, {"  "}, {"one", "two"}, {"one,two"}, {"bad\tid"}, {"\x7f"}, {"\u0085"}, {strings.Repeat("a", 129)}} {
		r := request("GET", discovery, "")
		r.Header["X-Request-Id"] = ids
		check(r)
	}
	for _, credentials := range [][]string{{"Bearer a", "Bearer b"}, {"Bearer a, Basic b"}, {"Bearer a Bearer b"}} {
		for _, r := range []*http.Request{request("GET", discovery, ""), request("POST", "/v1.0/user/unlink", "")} {
			r.Header["Authorization"] = credentials
			check(r)
		}
	}
	for _, body := range []string{"", "{", "{}", "null", validQuery + "{}", validQuery + "x",
		`{"devices":[]}`, `{"devices":[{}]}`, `{"Devices":[{"id":"a"}]}`,
		`{"devices":[{"id":"a","\u0069d":"b"}]}`,
		`{"devices":[{"id":"a","custom_data":{"a":1,"a":2}}]}`,
		validQuery + strings.Repeat(" ", 65537-len(validQuery))} {
		r := request("POST", query, body)
		r.ContentLength = -1
		check(r)
	}
	for _, body := range []string{validQuery, `{"payload":{"devices":[]}}`, `{"payload":{"devices":[{"id":"test","capabilities":[]}]}}`, `{"payload":{"devices":[` + target + "," + target + `]}}`,
		`{"payload":{"devices":[` + target + "," + strings.Replace(target, "temperature", "humidity", 1) + `]}}`,
		`{"payload":{"devices":[{"id":"test","capabilities":[` + capability + "," + capability + `]}]}}`} {
		check(request("POST", action, body))
	}
	for _, types := range [][]string{nil, {"text/plain"}, {"application/json", "application/json"}, {"application/json;charset=ascii"}, {"application/json; foo=bar"}} {
		r := request("POST", query, validQuery)
		r.Header["Content-Type"] = types
		check(r)
	}
	for _, suffix := range []string{"?foo=bar", "?", "?foo=1&%66oo=2", "?ACCESS_TOKEN=other", "?access_token=other"} {
		check(request("POST", "/v1.0/user/unlink"+suffix, ""))
	}
	check(request("POST", "/oauth/token", strings.Repeat("a", 65537)))
	check(request("HEAD", "/v1.0", strings.Repeat("a", 65537)))

	// Reject even 1-byte bodies on routes that forbid request payloads.
	for _, tc := range []struct{ method, path string }{
		{"GET", discovery},
		{"POST", "/v1.0/user/unlink"},
		{"HEAD", "/v1.0"},
		{"GET", "/oauth/authorize"},
	} {
		check(request(tc.method, tc.path, "x"))
	}

	// Reject Content-Encoding and trailers on public requests.
	for _, r := range []*http.Request{
		func() *http.Request {
			req := request("POST", query, validQuery)
			req.Header.Set("Content-Encoding", "gzip")
			return req
		}(),
		func() *http.Request {
			req := request("GET", discovery, "")
			req.Header.Set("Content-Encoding", "br")
			return req
		}(),
		func() *http.Request {
			req := request("POST", query, validQuery)
			req.Trailer = http.Header{"X-Checksum": {"abc"}}
			return req
		}(),
	} {
		check(r)
	}

	// Reject query strings and non-form media types on OAuth POST routes.
	for _, path := range []string{"/oauth/authorize", "/oauth/token"} {
		for _, targetPath := range []string{path + "?foo=bar", path + "?"} {
			r := request("POST", targetPath, "code=synthetic")
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			check(r)
		}
		for _, ct := range []string{"", "application/json", "text/plain", "application/x-www-form-urlencoded; foo=bar"} {
			r := request("POST", path, "code=synthetic")
			if ct == "" {
				r.Header.Del("Content-Type")
			} else {
				r.Header.Set("Content-Type", ct)
			}
			check(r)
		}
	}

	// Reject blank device IDs and missing/blank capability fields.
	check(request("POST", query, `{"devices":[{"id":"   "}]}`))
	for _, body := range []string{
		`{"payload":{"devices":[{"id":"  ","capabilities":[` + capability + `]}]}}`,
		`{"payload":{"devices":[{"id":"test","capabilities":[{"type":"  ","state":{"instance":"temperature","value":21}}]}]}}`,
		`{"payload":{"devices":[{"id":"test","capabilities":[{"type":"range","state":{"instance":"  ","value":21}}]}]}}`,
		`{"payload":{"devices":[{"id":"test","capabilities":[{"type":"range","state":{"instance":"temperature"}}]}]}}`,
	} {
		check(request("POST", action, body))
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	h.ServeHTTP(httptest.NewRecorder(), request("GET", discovery, "").WithContext(ctx))
}

func TestOAuthSecurityHeaders(t *testing.T) {
	h := newHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }), slog.New(slog.DiscardHandler))
	for _, tc := range []struct {
		method, path, body, ct string
		wantCSP                bool
	}{
		{"GET", "/oauth/authorize", "", "", true},
		{"POST", "/oauth/authorize", "code=12345678", "application/x-www-form-urlencoded", true},
		{"POST", "/oauth/token", "grant_type=refresh_token", "application/x-www-form-urlencoded", false},
	} {
		r := request(tc.method, tc.path, tc.body)
		if tc.ct != "" {
			r.Header.Set("Content-Type", tc.ct)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 204 {
			t.Fatalf("%s %s: got %d", tc.method, tc.path, w.Code)
		}
		if got := w.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s %s Cache-Control = %q, want no-store", tc.method, tc.path, got)
		}
		if tc.wantCSP {
			if got := w.Header().Get("Content-Security-Policy"); got != "default-src 'none'; base-uri 'none'; frame-ancestors 'none'" {
				t.Errorf("%s %s CSP = %q", tc.method, tc.path, got)
			}
			if got := w.Header().Get("X-Frame-Options"); got != "DENY" {
				t.Errorf("%s %s X-Frame-Options = %q", tc.method, tc.path, got)
			}
			if got := w.Header().Get("Referrer-Policy"); got != "no-referrer" {
				t.Errorf("%s %s Referrer-Policy = %q", tc.method, tc.path, got)
			}
		}
	}
}

func TestMetadataBoundaries(t *testing.T) {
	h := newHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }), slog.New(slog.DiscardHandler))
	r := request("GET", discovery, "")
	r.Header.Set("X-Request-Id", strings.Repeat("a", 128))
	r.Header["Extra"] = make([]string, 62) // plus Host and request ID
	size := len(discovery) + len("Host") + len(r.Host) + len("X-Request-Id") + 128 + 62*len("Extra")
	r.Header["Extra"][0] = strings.Repeat("a", 16384-size)
	check := func(want int) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("got %d, want %d", w.Code, want)
		}
	}
	check(204)
	r.RequestURI += "?"
	check(400)
	r.RequestURI = discovery
	r.Header["Extra"][0] = ""
	r.Header.Add("Extra", "")
	check(400)
}

func TestLogs(t *testing.T) {
	var buf bytes.Buffer
	h := newHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }), slog.New(slog.NewJSONHandler(&buf, nil)))
	r := request("POST", query+"?secret-marker", `{"devices":[{"id":"secret-marker"}]}`)
	r.Header.Set("Authorization", "Bearer secret-marker")
	r.Header.Set("Cookie", "secret-marker")
	h.ServeHTTP(httptest.NewRecorder(), r)
	var entry map[string]any
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil || entry["route"] != query || entry["status"] != float64(401) || entry["duration"] == nil {
		t.Error("missing request outcome")
	}
	h.ServeHTTP(httptest.NewRecorder(), request("GET", "/secret-marker", ""))
	r.Header.Set("X-Request-Id", "https://example.org/?code=secret-marker")
	h.ServeHTTP(httptest.NewRecorder(), r)
	r.Header.Add("X-Request-Id", "secret-marker")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if strings.Contains(buf.String(), "secret-marker") {
		t.Error("leaked untrusted metadata")
	}
}

func TestLogFingerprints(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"request_id": r.Header.Get("X-Request-Id")})
	})
	first, second := newHandler(next, logger), newHandler(next, logger)
	record := func(h *handler, id string, authorized bool) string {
		t.Helper()
		logs.Reset()
		r := request("GET", discovery, "")
		r.Header.Set("X-Request-Id", id)
		if authorized {
			r.Header.Set("Authorization", "Bearer synthetic")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if authorized {
			var body map[string]string
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body["request_id"] != id {
				t.Error("original request ID did not reach response")
			}
		} else if w.Code != 401 {
			t.Errorf("got %d, want 401", w.Code)
		}
		var entry struct {
			ID string `json:"request_id"`
		}
		mac := hmac.New(sha256.New, h.logKey[:])
		mac.Write([]byte(id))
		want := "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
		if json.Unmarshal(logs.Bytes(), &entry) != nil || entry.ID != want || strings.Contains(logs.String(), `"`+id+`"`) {
			t.Error("expected a keyed fingerprint without the raw request ID")
		}
		return entry.ID
	}
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32))
	seen := make(map[string]bool)
	for _, id := range []string{"sample-42", "12345678", token, "https://example.org/?code=synthetic"} {
		key := record(first, id, false)
		if seen[key] || key != record(first, id, true) || key == record(second, id, false) {
			t.Error("fingerprints must correlate only within a server and for the same ID")
		}
		seen[key] = true
	}
}

func TestTokenRejectionJSON(t *testing.T) {
	h := rejectHandler(t)
	for i := range 21 {
		r := request("POST", "/oauth/token?code=synthetic", "code=synthetic")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		status, body := 400, `{"error":"invalid_request"}`
		if i == 20 {
			status, body = 429, `{"error":"temporarily_unavailable"}`
		}
		if w.Code != status || w.Body.String() != body || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" {
			t.Fatal("unprotected token rejection")
		}
	}
}
