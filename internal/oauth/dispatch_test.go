package oauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

func TestFinalAuthorization(t *testing.T) {
	s, _, now := service(t)
	active := exchangeOK(t, s, codeBody(authorizeCode(t, s, "")))
	id := bearer(t, s, active.Access, 204)
	var sent int
	handoff := func() error { sent++; return nil }
	mustOK(t, s.Dispatch(t.Context(), id, handoff))
	ineligible := errors.New("mapping or approval changed")
	if !errors.Is(s.Dispatch(t.Context(), id, func() error { return ineligible }), ineligible) {
		t.Fatal("ignored final mapping decision")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	bad := id
	bad.Binding = storage.Digest{88}
	if s.Dispatch(t.Context(), bad, handoff) == nil || s.Dispatch(ctx, id, handoff) == nil || s.Dispatch(t.Context(), id, nil) == nil {
		t.Fatal("invalid dispatch")
	}
	next := exchangeOK(t, s, refreshBody(active.Refresh))
	if s.Dispatch(t.Context(), id, handoff) == nil {
		t.Fatal("rotated bearer authorized cached reply")
	}
	id = bearer(t, s, next.Access, 204)
	*now = now.Add(24 * time.Hour)
	if s.Dispatch(t.Context(), id, handoff) == nil {
		t.Fatal("expired bearer authorized write")
	}
	*now = now.Add(180 * 24 * time.Hour)
	if s.Dispatch(t.Context(), id, handoff) == nil || sent != 1 || snapshot(t, s).Data.Grant != nil {
		t.Fatal("expired family survived handoff")
	}
}

func TestDispatchBarrier(t *testing.T) {
	s, _, _ := service(t)
	active := exchangeOK(t, s, codeBody(authorizeCode(t, s, "")))
	id := bearer(t, s, active.Access, 204)
	started, finish := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.WithCallback(t.Context(), id.Binding, id.Generation, func(ctx context.Context, cb Identity) error {
			if err := s.Dispatch(ctx, cb, func() error { close(started); return nil }); err != nil {
				return err
			}
			<-finish // transport may complete after revocation
			if ctx.Err() == nil {
				return errors.New("callback not canceled")
			}
			if s.Dispatch(t.Context(), cb, func() error { t.Error("retry reached transport"); return nil }) == nil {
				return errors.New("retry allowed")
			}
			return nil
		})
	}()
	<-started
	p := pausedCommit{s.store, make(chan struct{}), make(chan struct{})}
	s.store = p
	revoked := make(chan error, 1)
	go func() { revoked <- s.RevokeLocal(t.Context()) }()
	<-p.started
	queued := make(chan error, 1)
	go func() {
		queued <- s.Dispatch(t.Context(), id, func() error { t.Error("queued write reached transport"); return nil })
	}()
	close(p.release)
	mustOK(t, <-revoked)
	close(finish)
	mustOK(t, <-done)
	if !errors.Is(<-queued, ErrDenied) {
		t.Fatal("queued work admitted")
	}
	err := s.WithCallback(t.Context(), id.Binding, id.Generation, func(context.Context, Identity) error {
		t.Fatal("old callback admitted")
		return nil
	})
	if !errors.Is(err, ErrDenied) {
		t.Fatal("unexpected callback decision")
	}
}

func TestCallbackResult(t *testing.T) {
	s, c, _ := service(t)
	active := exchangeOK(t, s, codeBody(authorizeCode(t, s, "")))
	id := bearer(t, s, active.Access, 204)
	const endpoint = "https://dialogs.yandex.net/api/v1/skills/test/callback/state"
	const unknown = `{"status":"error","error_code":"UNKNOWN_USER"}`
	response := func() http.Response {
		req, err := http.NewRequest("POST", endpoint, nil)
		mustOK(t, err)
		return http.Response{Request: req, StatusCode: 400, TLS: &tls.ConnectionState{ServerName: "dialogs.yandex.net", VerifiedChains: [][]*x509.Certificate{{{}}}}}
	}
	verified := response()
	var old Identity
	mustOK(t, s.WithCallback(t.Context(), id.Binding, id.Generation, func(ctx context.Context, cb Identity) error {
		old = cb
		s.skillID = ""
		empty := response()
		empty.Request.URL.Path = "/api/v1/skills//callback/state"
		mustOK(t, s.CallbackResult(ctx, cb, &empty, []byte(unknown)))
		s.skillID = "test"
		for _, mutate := range []func(*http.Response){
			func(r *http.Response) { r.StatusCode = 401 },
			func(r *http.Response) { r.TLS = nil },
			func(r *http.Response) { r.TLS.VerifiedChains = nil },
			func(r *http.Response) { r.TLS.VerifiedChains[0] = nil },
			func(r *http.Response) { r.Request.Host = "other.example" },
			func(r *http.Response) { r.Request.URL.Host = "other.example" },
			func(r *http.Response) { r.Request.URL.Path = "/api/v1/skills/other/callback/state" },
		} {
			r := response()
			mutate(&r)
			mustOK(t, s.CallbackResult(ctx, cb, &r, []byte(unknown)))
		}
		for _, body := range []string{"", unknown + "{}", `{"status":"ok","error_code":"UNKNOWN_USER"}`, `{"status":"error","error_code":"OTHER","error_code":"UNKNOWN_USER"}`} {
			mustOK(t, s.CallbackResult(ctx, cb, &verified, []byte(body)))
		}
		return s.Dispatch(ctx, cb, func() error { return nil })
	}))
	next := exchangeOK(t, s, codeBody(authorizeCode(t, s, "")))
	mustOK(t, s.CallbackResult(t.Context(), old, &verified, []byte(unknown)))
	fresh := bearer(t, s, next.Access, 204)
	mustOK(t, s.WithCallback(t.Context(), fresh.Binding, fresh.Generation, func(ctx context.Context, cb Identity) error {
		// Refreshing access does not change the callback generation.
		exchangeOK(t, s, refreshBody(next.Refresh))
		mustOK(t, s.Dispatch(ctx, cb, func() error { return nil }))
		return s.CallbackResult(ctx, cb, &verified, []byte(unknown))
	}))
	if snapshot(t, restart(t, s, c)).Data.Grant != nil {
		t.Fatal("verified UNKNOWN_USER did not revoke")
	}
}

func TestNilCallbackDenied(t *testing.T) {
	s, _, _ := service(t)
	active := exchangeOK(t, s, codeBody(authorizeCode(t, s, "")))
	id := bearer(t, s, active.Access, 204)
	if !errors.Is(s.WithCallback(t.Context(), id.Binding, id.Generation, nil), ErrDenied) {
		t.Fatal("nil callback admitted")
	}
}

func TestRecordDescriptorAuthAndAtomicity(t *testing.T) {
	s, _, now := service(t)
	active := exchangeOK(t, s, codeBody(authorizeCode(t, s, "")))
	id := bearer(t, s, active.Access, 204)

	fp1 := storage.Digest{1}
	fp2 := storage.Digest{2}
	mustOK(t, s.RecordDescriptor(t.Context(), id, fp1))
	snap1 := snapshot(t, s)
	if snap1.Data.Notifications.Descriptor != fp1 {
		t.Fatalf("descriptor = %x, want %x", snap1.Data.Notifications.Descriptor, fp1)
	}
	// Repeating the same fingerprint still validates the bearer without rewriting disk.
	mustOK(t, s.RecordDescriptor(t.Context(), id, fp1))
	if snapshot(t, s).Revision != snap1.Revision {
		t.Fatal("steady-state RecordDescriptor rewrote storage")
	}

	// Rotated access token (same generation) must fail with ErrDenied and leave Descriptor untouched.
	next := exchangeOK(t, s, refreshBody(active.Refresh))
	if !errors.Is(s.RecordDescriptor(t.Context(), id, fp2), ErrDenied) {
		t.Fatal("rotated bearer updated descriptor")
	}
	if !errors.Is(s.RecordDescriptor(t.Context(), id, fp1), ErrDenied) {
		t.Fatal("rotated bearer passed steady-state check")
	}
	if snapshot(t, s).Data.Notifications.Descriptor != fp1 {
		t.Fatal("rotated bearer mutated persisted descriptor")
	}

	// New bearer succeeds and updates descriptor; expired bearer fails without mutating disk.
	id2 := bearer(t, s, next.Access, 204)
	mustOK(t, s.RecordDescriptor(t.Context(), id2, fp2))
	if snapshot(t, s).Data.Notifications.Descriptor != fp2 {
		t.Fatal("fresh bearer did not update descriptor")
	}
	*now = now.Add(24 * time.Hour)
	fp3 := storage.Digest{3}
	if !errors.Is(s.RecordDescriptor(t.Context(), id2, fp3), ErrDenied) {
		t.Fatal("expired bearer updated descriptor")
	}
	if snapshot(t, s).Data.Notifications.Descriptor != fp2 {
		t.Fatal("expired bearer mutated persisted descriptor")
	}

	// Revocation clears descriptor and rejects further RecordDescriptor calls.
	mustOK(t, s.RevokeLocal(t.Context()))
	if !errors.Is(s.RecordDescriptor(t.Context(), id2, fp3), ErrDenied) {
		t.Fatal("revoked bearer admitted")
	}
	if snapshot(t, s).Data.Notifications.Descriptor != (storage.Digest{}) {
		t.Fatal("descriptor survived revocation")
	}
}
