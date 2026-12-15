package yandex

import (
	"bytes"
	"context"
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
		r := request("GET", discovery, "")
		r.Header["Authorization"] = credentials
		check(r)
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
		`{"payload":{"devices":[{"id":"test","capabilities":[` + capability + "," + capability + `]}]}}`} {
		check(request("POST", action, body))
	}
	for _, types := range [][]string{nil, {"text/plain"}, {"application/json", "application/json"}, {"application/json;charset=ascii"}} {
		r := request("POST", query, validQuery)
		r.Header["Content-Type"] = types
		check(r)
	}
	check(request("POST", "/oauth/token", strings.Repeat("a", 65537)))
	check(request("HEAD", "/v1.0", strings.Repeat("a", 65537)))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	h.ServeHTTP(httptest.NewRecorder(), request("GET", discovery, "").WithContext(ctx))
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
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil || entry["request_id"] != "sample-42" || entry["route"] != query || entry["status"] != float64(401) || entry["duration"] == nil {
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
