package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

const testSecret = "synthetic+%:client"
const formClient = "&client_id=test&client_secret=synthetic%2B%25%3Aclient"

func mustOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func service(t *testing.T) (*Service, *config.Config, *time.Time) {
	t.Helper()
	c := &config.Config{StateDir: t.TempDir(), InstallationDir: t.TempDir()}
	for _, dir := range []string{c.StateDir, c.InstallationDir} {
		mustOK(t, os.Chmod(dir, 0700))
	}
	mustOK(t, storage.Init(c))
	p, now := fixture(t)
	return openService(t, c, p), c, now
}

func openService(t *testing.T, c *config.Config, p *Pairing) *Service {
	t.Helper()
	store, err := storage.Open(c)
	mustOK(t, err)
	t.Cleanup(store.Close)
	return NewService(p, config.Yandex{SkillID: "test", OAuthClientSecret: testSecret}, store)
}

func restart(t *testing.T, s *Service, c *config.Config) *Service {
	t.Helper()
	s.pairing.Stop()
	mustOK(t, s.store.(*storage.Store).Shutdown(t.Context()))
	p, _ := fixture(t)
	p.now = s.pairing.now
	return openService(t, c, p)
}

func snapshot(t *testing.T, s *Service) storage.Snapshot {
	t.Helper()
	v, err := s.store.(*storage.Store).Read(t.Context())
	mustOK(t, err)
	return v
}

func authorizeCode(t *testing.T, s *Service, extra string) string {
	t.Helper()
	pin := s.OpenPairing(t.Context())
	cookie, csrf := getForm(t, s.pairing, query+extra, 200)
	w := post(s.pairing, cookie, "csrf="+csrf+"&code="+pin)
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil || w.Code != 303 || loc.Query().Get("code") == "" {
		t.Fatal("missing code")
	}
	return loc.Query().Get("code")
}

func codeBody(code string) string {
	return "grant_type=authorization_code&redirect_uri=" + callback + "&code=" + code
}

func refreshBody(token string) string { return "grant_type=refresh_token&refresh_token=" + token }

func tokenRequest(s *Service, body string, basic bool, mutate func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic {
		r.SetBasicAuth("test", url.QueryEscape(testSecret))
	}
	if mutate != nil {
		mutate(r)
	}
	w := httptest.NewRecorder()
	s.Token(w, r)
	return w
}

func result(t *testing.T, w *httptest.ResponseRecorder, status int, failure string) tokens {
	t.Helper()
	h := w.Header()
	if w.Code != status || h.Get("Cache-Control") != "no-store" || h.Get("Pragma") != "no-cache" || h.Get("Location") != "" || h.Get("Content-Type") != "application/json" || w.Body.Len() > 5000 {
		t.Fatalf("token status %d, want %d with protected JSON", w.Code, status)
	}
	if status != 200 {
		if w.Body.String() != `{"error":"`+failure+`"}` || (status == 401 && !strings.HasPrefix(h.Get("WWW-Authenticate"), "Basic ")) {
			t.Fatalf("expected only %s", failure)
		}
		return tokens{}
	}
	var out tokens
	if json.Unmarshal(w.Body.Bytes(), &out, json.RejectUnknownMembers(true)) != nil || out.Expires != 86400 || out.Type != "Bearer" || out.Access == out.Refresh {
		t.Fatal("invalid token response")
	}
	for _, value := range []string{out.Access, out.Refresh} {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
		if err != nil || len(raw) != 32 || len(value) != 43 {
			t.Fatal("invalid credential")
		}
	}
	return out
}

func exchangeOK(t *testing.T, s *Service, body string) tokens {
	t.Helper()
	return result(t, tokenRequest(s, body, true, nil), 200, "")
}

func rejected(t *testing.T, s *Service, body string) {
	t.Helper()
	result(t, tokenRequest(s, body, true, nil), 400, "invalid_grant")
}

func TestTokenValidation(t *testing.T) {
	s, _, now := service(t)
	body := codeBody(authorizeCode(t, s, pkce))
	valid := body + "&code_verifier=" + verifier
	for _, tc := range []struct {
		body    string
		failure string
	}{
		{body, "invalid_grant"}, {body + "&code_verifier=" + strings.Repeat("x", 43), "invalid_grant"},
		{strings.Replace(valid, callback, callback+"/", 1), "invalid_grant"},
		{valid + "&code_verifier=", "invalid_request"}, {valid + "&%63ode=x", "invalid_request"},
		{valid + "&client_id=test", "invalid_request"}, {valid + "&client_secret=", "invalid_request"},
		{valid + "&refresh_token=x", "invalid_request"}, {valid + "&code_challenge=x", "invalid_request"},
		{valid + "&name=%zz", "invalid_request"}, {"grant_type=authorization_code", "invalid_request"},
		{"grant_type=password", "unsupported_grant_type"}, {"", "invalid_request"},
	} {
		result(t, tokenRequest(s, tc.body, true, nil), 400, tc.failure)
	}
	for _, header := range []string{"Bearer x", "Basic ???", "Basic " + base64.StdEncoding.EncodeToString([]byte("test:%")), "Basic " + base64.StdEncoding.EncodeToString([]byte("test:wrong"))} {
		result(t, tokenRequest(s, valid, false, func(r *http.Request) { r.Header.Set("Authorization", header) }), 401, "invalid_client")
	}
	for _, modify := range []func(*http.Request){
		func(r *http.Request) { r.Header.Add("Authorization", r.Header.Get("Authorization")) },
		func(r *http.Request) { r.URL.RawQuery = "code=x" },
		func(r *http.Request) { r.Method = "GET" },
		func(r *http.Request) { r.Header.Del("Content-Type") },
		func(r *http.Request) { r.Header.Set("Content-Type", "application/json") },
		func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded; foo=bar") },
		func(r *http.Request) { r.Header.Add("Content-Type", "application/x-www-form-urlencoded") },
	} {
		result(t, tokenRequest(s, valid, true, modify), 400, "invalid_request")
	}
	for _, suffix := range []string{"", "&client_id=test&client_secret=wrong", strings.Replace(formClient, "test", "other", 1)} {
		result(t, tokenRequest(s, valid+suffix, false, nil), 400, "invalid_client")
	}
	first := result(t, tokenRequest(s, valid, true, func(r *http.Request) {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	}), 200, "")
	refresh := refreshBody(first.Refresh)
	for _, suffix := range []string{"&code_verifier=", "&code_verifier=" + verifier, "&redirect_uri=" + callback, "&code=x"} {
		result(t, tokenRequest(s, refresh+suffix, true, nil), 400, "invalid_request")
	}
	rotated := result(t, tokenRequest(s, refresh+formClient, false, nil), 200, "")
	bearer(t, s, first.Access, 401)
	bearer(t, s, rotated.Access, 204)
	withProof := codeBody(authorizeCode(t, s, pkce)) + "&code_verifier=" + verifier
	result(t, tokenRequest(s, withProof+formClient, false, nil), 200, "")
	bearer(t, s, rotated.Access, 401)
	noProof := codeBody(authorizeCode(t, s, ""))
	rejected(t, s, noProof+"&code_verifier="+verifier)
	result(t, tokenRequest(s, noProof+formClient, false, nil), 200, "")
	expired := codeBody(authorizeCode(t, s, ""))
	*now = now.Add(time.Minute)
	rejected(t, s, expired)
	for _, v := range []any{s, first, Identity{}, Authorization{}} {
		if fmt.Sprint(v) != "[redacted]" || fmt.Sprintf("%#v", v) != "[redacted]" || slog.AnyValue(v).Resolve().String() != "[redacted]" {
			t.Fatal("unredacted value")
		}
	}
}

func TestConsumedCodeReplayWrongRedirectRevokesFamily(t *testing.T) {
	s, c, _ := service(t)
	code := authorizeCode(t, s, "")
	first := exchangeOK(t, s, codeBody(code))
	body := "grant_type=authorization_code&redirect_uri=" + callback + "/&code=" + code
	rejected(t, s, body)
	bearer(t, s, first.Access, 401)
	if snapshot(t, restart(t, s, c)).Data.Grant != nil {
		t.Fatal("consumed code replay with wrong redirect did not revoke family")
	}
}

func TestBearerRejectsQueryAccessToken(t *testing.T) {
	s, _, _ := service(t)
	first := exchangeOK(t, s, codeBody(authorizeCode(t, s, "")))
	for _, tc := range []struct {
		target string
		auth   string
		want   int
	}{
		{"/v1.0/user/devices?access_token=other", "Bearer " + first.Access, 400},
		{"/v1.0/user/devices?ACCESS_TOKEN=other", "Bearer " + first.Access, 400},
		{"/v1.0/user/devices?foo=1&%66oo=2", "Bearer " + first.Access, 400},
		{"/v1.0/user/devices?%61ccess_token=other", "Bearer " + first.Access, 400},
		{"/v1.0/user/devices?access_token=" + first.Access, "Bearer " + first.Access, 400},
		{"/v1.0/user/devices?access_token=" + first.Access, "", 400},
		{"/v1.0/user/devices?%zz", "Bearer " + first.Access, 400},
		{"/v1.0/user/devices?code=noncredential", "Bearer invalid", 401},
	} {
		r := httptest.NewRequest("GET", tc.target, nil)
		if tc.auth != "" {
			r.Header.Set("Authorization", tc.auth)
		}
		w := httptest.NewRecorder()
		s.User(func(http.ResponseWriter, *http.Request, Identity) {
			t.Fatalf("unexpectedly admitted %s", tc.target)
		})(w, r)
		if w.Code != tc.want {
			t.Fatalf("%s: got %d, want %d", tc.target, w.Code, tc.want)
		}
		if tc.want == 401 && w.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Fatalf("%s: missing Bearer challenge", tc.target)
		}
	}
}

func bearer(t *testing.T, s *Service, access string, want int) Identity {
	t.Helper()
	r := httptest.NewRequest("GET", "/v1.0/user/devices", nil)
	if access != "" {
		r.Header.Set("Authorization", "Bearer "+access)
	}
	w := httptest.NewRecorder()
	var seen Identity
	s.User(func(w http.ResponseWriter, r *http.Request, id Identity) {
		if r.Header.Get("Authorization") != "" || id.Binding != s.pairing.binding || id.Generation == (storage.Digest{}) || !equal(id.access, sha256.Sum256([]byte(access))) {
			t.Fatal("bad identity")
		}
		seen = id
		w.WriteHeader(204)
	})(w, r)
	if w.Code != want || want == 401 && w.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("bearer status %d, want %d", w.Code, want)
	}
	return seen
}

func TestReplayAfterRestart(t *testing.T) {
	for _, kind := range []string{"code", "refresh", "expiry"} {
		t.Run(kind, func(t *testing.T) {
			s, c, now := service(t)
			code := authorizeCode(t, s, "")
			first := exchangeOK(t, s, codeBody(code))
			id := bearer(t, s, first.Access, 204)
			bearer(t, s, "", 401)
			bearer(t, s, first.Refresh, 401)
			*now = now.Add(24 * time.Hour)
			bearer(t, s, first.Access, 401)
			second := exchangeOK(t, s, refreshBody(first.Refresh))
			s = restart(t, s, c)
			if id.Generation != bearer(t, s, second.Access, 204).Generation {
				t.Fatal("rotation changed generation")
			}
			data, err := os.ReadFile(filepath.Join(c.StateDir, "state.json"))
			mustOK(t, err)
			for _, secret := range []string{code, first.Access, first.Refresh, second.Access, second.Refresh, testSecret} {
				if strings.Contains(string(data), secret) {
					t.Fatal("plaintext in storage")
				}
			}
			*now = now.Add(179*24*time.Hour + time.Second)
			before := snapshot(t, s)
			if before.Data.Grant.RefreshExpires <= now.Unix() {
				t.Fatal("rotation did not extend expiry")
			}
			rejected(t, s, refreshBody(opaque()))
			result(t, tokenRequest(s, refreshBody(first.Refresh), false, nil), 400, "invalid_client")
			if snapshot(t, s).Revision != before.Revision {
				t.Fatal("unknown or unauthenticated token mutated grant")
			}
			// Make both successors live when replay is detected, even though
			// the original token's 180-day lifetime has already elapsed.
			if kind != "expiry" {
				second = exchangeOK(t, s, refreshBody(second.Refresh))
				bearer(t, s, second.Access, 204)
			}
			switch kind {
			case "code":
				rejected(t, s, codeBody(code))
			case "refresh":
				rejected(t, s, refreshBody(first.Refresh))
			case "expiry":
				*now = time.Unix(before.Data.Grant.RefreshExpires, 0)
				rejected(t, s, refreshBody(second.Refresh))
			}
			s = restart(t, s, c)
			if snapshot(t, s).Data.Grant != nil {
				t.Fatal("revocation not durable")
			}
			rejected(t, s, refreshBody(second.Refresh))
			bearer(t, s, second.Access, 401)
		})
	}
}

func TestExchangeContention(t *testing.T) {
	for _, kind := range []string{"code", "refresh"} {
		t.Run(kind, func(t *testing.T) {
			s, _, _ := service(t)
			body := codeBody(authorizeCode(t, s, ""))
			if kind == "refresh" {
				body = refreshBody(exchangeOK(t, s, body).Refresh)
			}
			replies := make(chan *httptest.ResponseRecorder, 8)
			start := make(chan struct{})
			for range cap(replies) {
				go func() { <-start; replies <- tokenRequest(s, body, true, nil) }()
			}
			close(start)
			wins := 0
			for range cap(replies) {
				w := <-replies
				if w.Code == 200 {
					wins++
					result(t, w, 200, "")
				} else {
					result(t, w, 400, "invalid_grant")
				}
			}
			if wins != 1 || snapshot(t, s).Data.Grant != nil {
				t.Fatal("expected one winner followed by replay revocation")
			}
		})
	}
}

func TestReplayCapacity(t *testing.T) {
	for _, kind := range []string{"oldest", "current"} {
		t.Run(kind, func(t *testing.T) {
			s, c, _ := service(t)
			issued := exchangeOK(t, s, codeBody(authorizeCode(t, s, "")))
			oldest := opaque()
			mustOK(t, s.store.(*storage.Store).Update(t.Context(), func(d *storage.Data) error {
				d.Grant.Spent = []storage.Digest{sha256.Sum256([]byte(oldest))}
				for i := range 4094 {
					d.Grant.Spent = append(d.Grant.Spent, sha256.Sum256([]byte(fmt.Sprint(i))))
				}
				return nil
			}))
			last := exchangeOK(t, s, refreshBody(issued.Refresh))
			s = restart(t, s, c)
			v := snapshot(t, s)
			history := v.Data.Grant.Spent
			if len(history) != 4096 || !equal(history[4095], sha256.Sum256([]byte(issued.Refresh))) {
				t.Fatal("history lost at boundary")
			}
			rejected(t, s, refreshBody(opaque()))
			if snapshot(t, s).Revision != v.Revision {
				t.Fatal("unknown token revoked full family")
			}
			candidate := oldest
			if kind == "current" {
				candidate = last.Refresh
			}
			rejected(t, s, refreshBody(candidate))
			bearer(t, s, last.Access, 401)
			if snapshot(t, restart(t, s, c)).Data.Grant != nil {
				t.Fatal("capacity revocation lost")
			}
		})
	}
}

func TestReplacementCancelsUser(t *testing.T) {
	s, _, _ := service(t)
	old := codeBody(authorizeCode(t, s, ""))
	first := exchangeOK(t, s, old)
	start := make(chan Identity, 1)
	done := make(chan struct{})
	r := httptest.NewRequest("GET", "/v1.0/user/devices", nil)
	r.Header.Set("Authorization", "Bearer "+first.Access)
	go s.User(func(_ http.ResponseWriter, r *http.Request, id Identity) {
		start <- id
		<-r.Context().Done()
		close(done)
	})(httptest.NewRecorder(), r)
	var id Identity
	select {
	case id = <-start:
	case <-time.After(time.Second):
		t.Fatal("bearer not admitted")
	}
	next := exchangeOK(t, s, codeBody(authorizeCode(t, s, "")))
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("request not canceled")
	}
	rejected(t, s, old)
	rejected(t, s, refreshBody(first.Refresh))
	mustOK(t, s.Revoke(t.Context(), id.Generation))
	fresh := bearer(t, s, next.Access, 204)
	if fresh.Generation == id.Generation {
		t.Fatal("generation reused")
	}
	pending := codeBody(authorizeCode(t, s, ""))
	mustOK(t, s.Revoke(t.Context(), fresh.Generation))
	rejected(t, s, pending)
	bearer(t, s, next.Access, 401)
}

func TestIdleGrantExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _, _ := service(t)
		s.pairing.now = time.Now
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		first := exchangeOK(t, s, codeBody(authorizeCode(t, s, "")))
		synctest.Wait()
		time.Sleep(24 * time.Hour)
		exchangeOK(t, s, refreshBody(first.Refresh))
		synctest.Wait()
		time.Sleep(179 * 24 * time.Hour)
		synctest.Wait()
		if snapshot(t, s).Data.Grant == nil {
			t.Fatal("old deadline revoked successor")
		}
		time.Sleep(24 * time.Hour)
		synctest.Wait()
		if snapshot(t, s).Data.Grant != nil {
			t.Fatal("idle grant survived expiry")
		}
		stop()
		mustOK(t, <-done)
	})
}

// Simulate failure after the update has produced a new grant but before
// storage acknowledges the commit. Storage tests inject each fsync failure.
type failedCommit struct{ grantStore }

func (f failedCommit) UpdateGrant(ctx context.Context, change func(*storage.GrantTransaction) error) error {
	return f.grantStore.UpdateGrant(ctx, func(d *storage.GrantTransaction) error {
		if err := change(d); err != nil {
			return err
		}
		return storage.ErrInvalid
	})
}

func TestCommitBeforeResponse(t *testing.T) {
	for _, kind := range []string{"issue", "replace", "rotate", "replay"} {
		t.Run(kind, func(t *testing.T) {
			s, _, _ := service(t)
			body := codeBody(authorizeCode(t, s, ""))
			var first tokens
			if kind != "issue" {
				first = exchangeOK(t, s, body)
				switch kind {
				case "replace":
					body = codeBody(authorizeCode(t, s, ""))
				case "rotate":
					body = refreshBody(first.Refresh)
				}
			}
			s.store = failedCommit{s.store}
			result(t, tokenRequest(s, body, true, nil), 500, "server_error")
			if s.pairing.Open() != "" {
				t.Fatal("pairing reopened after failure")
			}
			if first.Access != "" {
				bearer(t, s, first.Access, 503)
			}
			result(t, tokenRequest(s, body, true, nil), 500, "server_error")
		})
	}
}
