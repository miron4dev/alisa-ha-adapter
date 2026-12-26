package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

func TestBrokerUnconfirmedGateAndUnifiedDrainHooks(t *testing.T) {
	s, _, _ := service(t)
	p := s.pairing
	ctx := context.Background()

	var confirmed atomic.Bool
	curBinding := storage.Digest(p.Binding())
	var cancelCalls atomic.Int32
	var drainCalls atomic.Int32
	var lastDrainAccess storage.Digest
	var warnReasons []string

	s.SetBrokerHooks(BrokerHooks{
		Confirm: func() (storage.Digest, bool) {
			return curBinding, confirmed.Load()
		},
		OnCancel: func(_, _ storage.Digest) {
			cancelCalls.Add(1)
		},
		OnDrain: func(_ context.Context, _, access storage.Digest) DrainReport {
			drainCalls.Add(1)
			lastDrainAccess = access
			return DrainReport{HandedOff: 1, ActionIDs: []string{"act-1"}}
		},
		OnWarn: func(reason string, _ DrainReport) {
			warnReasons = append(warnReasons, reason)
		},
	})

	// 1. While unconfirmed: OpenPairing refuses (returns "").
	if pin := s.OpenPairing(ctx); pin != "" {
		t.Fatalf("OpenPairing must refuse while unconfirmed, got %q", pin)
	}

	// 2. Confirm -> OpenPairing succeeds, complete browser flow & token exchange.
	confirmed.Store(true)
	tok := linkGrant(t, s, p)
	firstAccessDigest := sha256.Sum256([]byte(tok.Access))

	// 3. Rotate tokens while confirmed -> OnDrain receives the superseded bearer access digest!
	tok2 := postToken(t, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.Refresh}}, http.StatusOK)
	if lastDrainAccess != firstAccessDigest {
		t.Fatalf("refresh rotation must drain superseded bearer access digest")
	}

	// 4. Drop Broker confirmation:
	//    - Valid current refresh token MUST return 503 temporarily_unavailable (NOT rotate!).
	//    - Replayed spent refresh token MUST STILL revoke the family durably (400 invalid_grant)!
	confirmed.Store(false)
	res503 := postTokenRaw(t, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok2.Refresh}})
	if res503.Code != http.StatusServiceUnavailable || !strings.Contains(res503.Body.String(), "temporarily_unavailable") {
		t.Fatalf("valid refresh while unconfirmed: code=%d body=%s", res503.Code, res503.Body.String())
	}
	resReplay := postTokenRaw(t, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.Refresh}})
	if resReplay.Code != http.StatusBadRequest || !strings.Contains(resReplay.Body.String(), "invalid_grant") {
		t.Fatalf("replayed refresh while unconfirmed must revoke with 400 invalid_grant: code=%d body=%s", resReplay.Code, resReplay.Body.String())
	}
	// Confirm family was durably revoked even while Broker was unconfirmed!
	confirmed.Store(true)
	resAfterReplay := postTokenRaw(t, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok2.Refresh}})
	if resAfterReplay.Code != http.StatusBadRequest {
		t.Fatalf("grant survived replay revocation: code=%d", resAfterReplay.Code)
	}

	// 5. Re-link, then test RevokeLocalWithReport (works offline!) returns DrainReport.
	_ = linkGrant(t, s, p)
	confirmed.Store(false)
	rep, err := s.RevokeLocalWithReport(ctx)
	if err != nil || rep.HandedOff != 1 {
		t.Fatalf("RevokeLocalWithReport offline: rep=%+v err=%v", rep, err)
	}

	// 6. Re-link, then test RevokeForBindingChange (B28) revokes old grant and updates binding
	// with exactly one drain (no double drain via transactLocked auto-revoke).
	confirmed.Store(true)
	tokB28 := linkGrant(t, s, p)
	newBind := sha256.Sum256([]byte("new-broker-installation"))
	curBinding = newBind
	drainsBefore := drainCalls.Load()
	warnsBefore := len(warnReasons)
	if _, err := s.RevokeForBindingChange(ctx, newBind); err != nil {
		t.Fatalf("RevokeForBindingChange: %v", err)
	}
	if got := drainCalls.Load() - drainsBefore; got != 1 {
		t.Fatalf("RevokeForBindingChange must drain exactly once, got %d (warns=%v)", got, warnReasons[warnsBefore:])
	}
	if gotWarns := warnReasons[warnsBefore:]; len(gotWarns) != 1 || gotWarns[0] != "installation_changed" {
		t.Fatalf("RevokeForBindingChange warn reasons = %v, want [installation_changed]", gotWarns)
	}
	if postTokenRaw(t, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokB28.Refresh}}).Code != http.StatusBadRequest {
		t.Fatalf("old grant survived B28 RevokeForBindingChange")
	}

	if cancelCalls.Load() == 0 || drainCalls.Load() == 0 || len(warnReasons) == 0 {
		t.Fatalf("expected cancel/drain/warn hooks to fire: cancel=%d drain=%d warns=%v", cancelCalls.Load(), drainCalls.Load(), warnReasons)
	}
}

func linkGrant(t *testing.T, s *Service, p *Pairing) tokens {
	t.Helper()
	pin := s.OpenPairing(context.Background())
	if pin == "" {
		t.Fatalf("OpenPairing failed")
	}
	// Drive authorize directly via Pairing.begin + Pairing.approve.
	req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id="+p.clientID+"&response_type=code&redirect_uri="+url.QueryEscape(redirectURI), http.NoBody)
	req.RemoteAddr = "192.0.2.1:1234"
	rec := httptest.NewRecorder()
	p.Authorize(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /oauth/authorize: code=%d", rec.Code)
	}
	body := rec.Body.String()
	_, after, ok := strings.Cut(body, `name="csrf" value="`)
	if !ok {
		t.Fatalf("missing csrf")
	}
	csrf, _, _ := strings.Cut(after, `"`)
	form := url.Values{"csrf": {csrf}, "code": {pin}}
	post := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.RemoteAddr = "192.0.2.1:1234"
	for _, c := range rec.Result().Cookies() {
		post.AddCookie(c)
	}
	rec2 := httptest.NewRecorder()
	p.Authorize(rec2, post)
	if rec2.Code != http.StatusSeeOther {
		t.Fatalf("POST /oauth/authorize: code=%d", rec2.Code)
	}
	loc, _ := url.Parse(rec2.Header().Get("Location"))
	code := loc.Query().Get("code")
	return postToken(t, s, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}}, http.StatusOK)
}

func postTokenRaw(t *testing.T, s *Service, vals url.Values) *httptest.ResponseRecorder {
	t.Helper()
	vals.Set("client_id", s.pairing.clientID)
	vals.Set("client_secret", testSecret)
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(vals.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	s.Token(rec, req)
	return rec
}

func postToken(t *testing.T, s *Service, vals url.Values, wantStatus int) tokens {
	t.Helper()
	rec := postTokenRaw(t, s, vals)
	if rec.Code != wantStatus {
		t.Fatalf("POST /oauth/token: got %d want %d body=%s", rec.Code, wantStatus, rec.Body.String())
	}
	var out tokens
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode tokens: %v", err)
	}
	return out
}
