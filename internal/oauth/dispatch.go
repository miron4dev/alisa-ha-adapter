package oauth

import (
	"context"
	"encoding/json/v2"
	"net/http"

	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

type boundaryError string

func (e boundaryError) Error() string        { return string(e) }
func (boundaryError) SafeTransportBoundary() {}

// ErrDenied means no handoff was authorized.
var ErrDenied error = boundaryError("link authorization denied")

// Dispatch serializes each write, cached reply or callback attempt with
// revocation and rotation. Call it after waiting, including on every retry.
// Under the grant and store locks, handoff must check current exposure,
// operation and approval and mark the handoff. It must not reenter either
// lock or perform I/O. Only a successful handoff may proceed to the socket.
func (s *Service) Dispatch(ctx context.Context, id Identity, handoff func() error) error {
	decision := ErrDenied
	err := s.transact(ctx, func(tx *storage.GrantTransaction, now int64) error {
		g := tx.Grant
		if g == nil || g.Binding != id.Binding || g.Generation != id.Generation || ctx.Err() != nil || handoff == nil {
			return errUnchanged
		}
		if !id.callback && (now >= g.AccessExpires || !equal(id.access, g.Access)) {
			return errUnchanged
		}
		decision = handoff()
		return errUnchanged
	})
	if err != nil {
		return storage.ErrInvalid
	}
	return decision
}

// RecordDescriptor verifies the original unexpired bearer under the same
// serialization as revocation and refresh, then atomically persists the
// discovery descriptor fingerprint when it changed. A rotated, expired, or
// revoked credential returns ErrDenied without mutating durable storage.
func (s *Service) RecordDescriptor(ctx context.Context, id Identity, fp storage.Digest) error {
	decision := ErrDenied
	err := s.transact(ctx, func(tx *storage.GrantTransaction, now int64) error {
		g := tx.Grant
		if g == nil || g.Binding != id.Binding || g.Generation != id.Generation || ctx.Err() != nil {
			return errUnchanged
		}
		if !id.callback && (now >= g.AccessExpires || !equal(id.access, g.Access)) {
			return errUnchanged
		}
		decision = nil
		if tx.Descriptor == fp {
			return errUnchanged
		}
		tx.Descriptor = fp
		return nil
	})
	if err != nil {
		return storage.ErrInvalid
	}
	return decision
}

// WithCallback tracks a delivery through cancellation, including retry waits.
// The worker runs outside the locks and must use Dispatch for each attempt.
func (s *Service) WithCallback(ctx context.Context, binding, generation storage.Digest, work func(context.Context, Identity) error) error {
	if work == nil {
		return ErrDenied
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	id := &Identity{Binding: binding, Generation: generation, callback: true}
	if err := s.Dispatch(ctx, *id, func() error {
		s.requests[id] = cancel
		return nil
	}); err != nil {
		return err
	}
	defer s.release(id)
	return work(ctx, *id)
}

// CallbackResult consumes a complete, bounded error body from the callback
// transport. Only the verified endpoint for this skill may end the family.
// A late response is scoped to the generation that actually sent the request.
func (s *Service) CallbackResult(ctx context.Context, id Identity, res *http.Response, body []byte) error {
	if s.skillID == "" || !id.callback || id.Binding != storage.Digest(s.pairing.Binding()) || res == nil || res.StatusCode != http.StatusBadRequest ||
		res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || len(res.TLS.VerifiedChains[0]) == 0 || res.TLS.ServerName != "dialogs.yandex.net" ||
		res.Request == nil || (res.Request.Host != "" && res.Request.Host != "dialogs.yandex.net") || res.Request.Method != http.MethodPost || res.Request.URL == nil {
		return nil
	}
	base := "https://dialogs.yandex.net/api/v1/skills/" + s.skillID + "/callback/"
	if target := res.Request.URL.String(); target != base+"state" && target != base+"discovery" {
		return nil
	}
	var reply struct {
		Status    string `json:"status"`
		Code      string `json:"error_code"`
		Message   string `json:"error_message"`
		RequestID string `json:"request_id"`
	}
	if len(body) <= 64<<10 && json.Unmarshal(body, &reply, json.RejectUnknownMembers(true)) == nil && reply.Status == "error" && reply.Code == "UNKNOWN_USER" {
		return s.Revoke(ctx, id.Generation)
	}
	return nil
}
