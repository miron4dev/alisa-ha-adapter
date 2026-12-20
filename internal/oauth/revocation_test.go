package oauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

func unlink(s *Service, access string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/v1.0/user/unlink", nil)
	r.Header.Set("Authorization", "Bearer "+access)
	r.Header.Set("X-Request-Id", `request"42`)
	w := httptest.NewRecorder()
	s.Unlink(w, r)
	return w
}

func TestRevoke(t *testing.T) {
	for _, local := range []bool{false, true} {
		s, c, _ := service(t)
		first := exchangeOK(t, s, codeBody(authorizeCode(t, s, "")))
		active := exchangeOK(t, s, refreshBody(first.Refresh))
		pending := codeBody(authorizeCode(t, s, ""))
		mustOK(t, s.store.(*storage.Store).Update(t.Context(), func(d *storage.Data) error {
			d.Requests = []storage.Request{{ID: storage.Digest{1}, Payload: storage.Digest{2}, Mapping: storage.Digest{3}, Pending: true, Expires: 10}}
			d.Notifications.Lost = 1
			return nil
		}))
		if w := unlink(s, first.Access); w.Code != 401 || w.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Fatal("rotated bearer accepted")
		}
		if local {
			mustOK(t, s.RevokeLocal(t.Context()))
		} else if w := unlink(s, active.Access); w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || w.Body.String() != `{"request_id":"request\"42"}` {
			t.Fatal("wrong unlink response")
		}
		rejected(t, s, pending)
		if w := unlink(s, active.Access); w.Code != 401 {
			t.Fatal("unlink replay succeeded")
		}
		pin := s.OpenPairing(t.Context())
		cookie, csrf := getForm(t, s.pairing, query, 200)
		before := snapshot(t, s).Revision
		mustOK(t, s.RevokeLocal(t.Context()))
		if post(s.pairing, cookie, "csrf="+csrf+"&code="+pin).Code != 403 {
			t.Fatal("old browser approved")
		}
		s = restart(t, s, c)
		v := snapshot(t, s)
		if v.Revision != before || v.Data.Grant != nil || v.Data.Notifications.Lost != 0 || len(v.Data.Requests) > 0 {
			t.Fatal("revocation not durable or idempotent")
		}
		bearer(t, s, active.Access, 401)
		rejected(t, s, refreshBody(active.Refresh))
	}
}

func TestFailedRevocation(t *testing.T) {
	for _, local := range []bool{true, false} {
		s, _, _ := service(t)
		active := exchangeOK(t, s, codeBody(authorizeCode(t, s, "")))
		s.store = failedCommit{s.store}
		if local {
			if s.RevokeLocal(t.Context()) == nil {
				t.Fatal("acknowledged failure")
			}
		} else if w := unlink(s, active.Access); w.Code != 503 || w.Body.Len() != 0 {
			t.Fatal("acknowledged failed unlink")
		}
		bearer(t, s, active.Access, 503)
		if s.pairing.Open() != "" || s.RevokeLocal(t.Context()) == nil {
			t.Fatal("resumed after failure")
		}
	}
}

// Hold the writer after invalidation and before either record can change.
type pausedCommit struct {
	grantStore
	started, release chan struct{}
}

func (p pausedCommit) UpdateGrant(ctx context.Context, change func(*storage.GrantTransaction) error) error {
	return p.grantStore.UpdateGrant(ctx, func(tx *storage.GrantTransaction) error {
		if err := change(tx); err != nil {
			return err
		}
		close(p.started)
		<-p.release
		return nil
	})
}

func TestRevokeDuringDrain(t *testing.T) {
	s, c, _ := service(t)
	active := exchangeOK(t, s, codeBody(authorizeCode(t, s, "")))
	pin := s.OpenPairing(t.Context())
	cookie, csrf := getForm(t, s.pairing, query, 200)
	p := pausedCommit{s.store, make(chan struct{}), make(chan struct{})}
	s.store = p
	done := make(chan error, 1)
	go func() { done <- s.RevokeLocal(t.Context()) }()
	<-p.started
	rotated := make(chan int, 1)
	go func() { rotated <- tokenRequest(s, refreshBody(active.Refresh), true, nil).Code }()
	ctx, stop := context.WithCancel(t.Context())
	stop()
	drained := make(chan error, 1)
	go func() { drained <- s.Run(ctx) }()
	status := post(s.pairing, cookie, "csrf="+csrf+"&code="+pin).Code
	select {
	case <-done:
		t.Fatal("returned before commit")
	default:
	}
	close(p.release)
	mustOK(t, <-done)
	mustOK(t, <-drained)
	if status != http.StatusForbidden || <-rotated == 200 {
		t.Fatal("admitted during revocation")
	}
	s.store = p.grantStore
	s = restart(t, s, c)
	bearer(t, s, active.Access, 401)
	rejected(t, s, refreshBody(active.Refresh))
}

func TestMalformedUnlinkPreservesLink(t *testing.T) {
	s, _, _ := service(t)
	active := exchangeOK(t, s, codeBody(authorizeCode(t, s, "")))
	before := snapshot(t, s).Revision
	for _, suffix := range []string{"?foo=bar", "?", "?foo=1&%66oo=2", "?ACCESS_TOKEN=other", "?access_token=other", "duplicate", "combined", "invalidID"} {
		path := "/v1.0/user/unlink"
		if strings.HasPrefix(suffix, "?") {
			path += suffix
		}
		r := httptest.NewRequest("POST", path, nil)
		r.Header.Set("Authorization", "Bearer "+active.Access)
		r.Header.Set("X-Request-Id", "sample")
		switch suffix {
		case "duplicate":
			r.Header.Add("Authorization", r.Header.Get("Authorization"))
		case "combined":
			r.Header.Set("Authorization", r.Header.Get("Authorization")+", Bearer other")
		case "invalidID":
			r.Header.Set("X-Request-Id", "\xff")
		}
		w := httptest.NewRecorder()
		s.Unlink(w, r)
		if w.Code != 400 || w.Body.Len() != 0 || snapshot(t, s).Revision != before {
			t.Errorf("%s: status=%d, revision=%d", suffix, w.Code, snapshot(t, s).Revision)
		}
	}
	bearer(t, s, active.Access, 204)
}

func TestPairingAtGrantExpiry(t *testing.T) {
	for _, offset := range []time.Duration{-time.Second, 0, time.Second} {
		t.Run(offset.String(), func(t *testing.T) {
			s, _, now := service(t)
			first := exchangeOK(t, s, codeBody(authorizeCode(t, s, "")))
			deadline := time.Unix(snapshot(t, s).Data.Grant.RefreshExpires, 0)
			*now = deadline.Add(offset)
			pending := codeBody(authorizeCode(t, s, ""))
			if linked := snapshot(t, s).Data.Grant != nil; linked != (offset < 0) {
				t.Error("wrong generation when window opened")
			}
			if w := unlink(s, opaque()); w.Code != 401 {
				t.Fatal("invalid bearer accepted")
			}
			if offset < 0 {
				*now = deadline
				rejected(t, s, pending)
				if snapshot(t, s).Data.Grant != nil {
					t.Fatal("expiry retained old grant")
				}
				return
			}
			next := exchangeOK(t, s, pending)
			rejected(t, s, refreshBody(first.Refresh))
			bearer(t, s, next.Access, 204)
		})
	}
}

func TestPairingWaitsForDurableExpiry(t *testing.T) {
	s, _, now := service(t)
	exchangeOK(t, s, codeBody(authorizeCode(t, s, "")))
	*now = time.Unix(snapshot(t, s).Data.Grant.RefreshExpires, 0)
	s.store = failedCommit{s.store}
	if s.OpenPairing(t.Context()) != "" || s.pairing.Open() != "" {
		t.Fatal("window opened after failed expiry")
	}
}
