package yandex

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
)

func TestAuthorizationLogRedaction(t *testing.T) {
	var logs bytes.Buffer
	pairing := oauth.NewPairing("example", [32]byte{1})
	defer pairing.Stop()
	h := newHandler(http.HandlerFunc(pairing.Authorize), slog.New(slog.NewJSONHandler(&logs, nil)))
	pin := pairing.Open()
	const path = "/oauth/authorize"
	const params = "?response_type=code&client_id=example&redirect_uri=https://social.yandex.net/broker/redirect&state=synthetic-state"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request("GET", path+params+"&client_secret=synthetic-secret", ""))
	if w.Code != 400 {
		t.Fatal("unexpected client secret accepted")
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, request("GET", path+params, ""))
	response := w.Result()
	defer response.Body.Close()
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
	if w.Code != 200 || len(response.Cookies()) != 1 || len(csrf) != 2 {
		t.Fatal("missing browser transaction")
	}
	cookie := response.Cookies()[0]
	r := request("POST", path, url.Values{"csrf": {csrf[1]}, "code": {pin}}.Encode())
	r.AddCookie(cookie)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil || w.Code != 303 || loc.Query().Get("code") == "" || !strings.Contains(logs.String(), `"status":303`) {
		t.Fatal("missing authorization or log record")
	}
	for _, value := range []string{pin, cookie.Value, csrf[1], loc.Query().Get("code"), "synthetic-state", "synthetic-secret", "redirect_uri", "code="} {
		if strings.Contains(logs.String(), value) {
			t.Fatal("private browser data reached logs")
		}
	}
}
