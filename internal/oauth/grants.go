package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/url"
	"sync"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

const (
	accessLifetime  = 24 * time.Hour
	refreshLifetime = 180 * accessLifetime
)

type grantStore interface {
	UpdateGrant(context.Context, func(*storage.GrantTransaction) error) error
}

// Service serializes grant changes and bearer admission. Pairing has its
// own short lock so stopping browser admission never waits for disk I/O.
type Service struct {
	pairing  *Pairing
	skillID  string
	secret   [32]byte
	store    grantStore
	mu       sync.Mutex
	stopped  bool
	requests map[*Identity]context.CancelCauseFunc
	changed  chan struct{}
}

// NewService uses the same installation binding and clock as browser consent.
func NewService(p *Pairing, y config.Yandex, store grantStore) *Service {
	return &Service{pairing: p, skillID: y.SkillID, secret: sha256.Sum256([]byte(y.OAuthClientSecret)), store: store,
		requests: make(map[*Identity]context.CancelCauseFunc), changed: make(chan struct{}, 1)}
}

func (*Service) String() string { return "[redacted]" }

// GoString protects credential digests in diagnostics.
func (*Service) GoString() string { return "[redacted]" }

// LogValue protects credential digests in structured logs.
func (*Service) LogValue() slog.Value { return slog.StringValue("[redacted]") }

var errUnchanged = errors.New("no grant change")

// Once a decision has been made, a disconnected peer cannot cancel the
// durable recording of a spent credential or the revocation it triggered.
func (s *Service) transact(ctx context.Context, change func(*storage.GrantTransaction, int64) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.transactLocked(ctx, change)
}

// OpenPairing orders private admission with expiry and revocation. An overdue
// grant must finish its durable invalidation before a fresh window can exist.
func (s *Service) OpenPairing(ctx context.Context) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.transactLocked(ctx, func(*storage.GrantTransaction, int64) error { return errUnchanged })
	if err != nil || ctx.Err() != nil {
		return ""
	}
	return s.pairing.Open()
}

func (s *Service) transactLocked(ctx context.Context, change func(*storage.GrantTransaction, int64) error) error {
	if s.stopped {
		return storage.ErrInvalid
	}
	err := s.store.UpdateGrant(context.WithoutCancel(ctx), func(d *storage.GrantTransaction) error {
		now := s.pairing.now().Unix()
		if g := d.Grant; g != nil && (g.RefreshExpires <= now || g.Binding != s.pairing.binding) {
			s.invalidate(d)
			return nil
		}
		return change(d, now)
	})
	if errors.Is(err, errUnchanged) {
		return nil
	}
	if err != nil {
		s.stopLocked(storage.ErrInvalid)
	}
	select {
	case s.changed <- struct{}{}:
	default:
	}
	return err
}

func (s *Service) cancelRequests(cause error) {
	for _, cancel := range s.requests {
		cancel(cause)
	}
	clear(s.requests)
}

func (s *Service) stopLocked(cause error) {
	s.stopped = true
	s.cancelRequests(cause)
	s.pairing.Stop()
}

func (s *Service) invalidate(d *storage.GrantTransaction) {
	s.cancelRequests(ErrDenied)
	s.pairing.mu.Lock()
	s.pairing.clearLocked()
	s.pairing.mu.Unlock()
	d.Grant = nil
}

// RevokeLocal also discards pending pairing when there is no durable link.
func (s *Service) RevokeLocal(ctx context.Context) error {
	return s.transact(ctx, func(tx *storage.GrantTransaction, _ int64) error {
		linked := tx.Grant != nil
		s.invalidate(tx)
		if !linked {
			return errUnchanged
		}
		return nil
	})
}

// Revoke ends only the expected generation. A late completion from an old
// family must leave a replacement and any new browser transaction intact.
func (s *Service) Revoke(ctx context.Context, generation storage.Digest) error {
	return s.transact(ctx, func(d *storage.GrantTransaction, _ int64) error {
		if d.Grant == nil || d.Grant.Generation != generation {
			return errUnchanged
		}
		s.invalidate(d)
		return nil
	})
}

// Run expires idle grants too. The transaction always checks the latest
// deadline, even when an old timer races a successful refresh.
func (s *Service) Run(ctx context.Context) error {
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.stopLocked(context.Canceled)
	}()
	for {
		var expires int64
		err := s.transact(ctx, func(d *storage.GrantTransaction, _ int64) error {
			if d.Grant != nil {
				expires = d.Grant.RefreshExpires
			}
			return errUnchanged
		})
		if err != nil {
			return err
		}
		var deadline <-chan time.Time
		if expires != 0 {
			deadline = time.After(time.Unix(expires, 0).Sub(s.pairing.now()))
		}
		select {
		case <-ctx.Done():
			return nil
		case <-deadline:
		case <-s.changed:
		}
	}
}

func equal(a, b storage.Digest) bool {
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

func (s *Service) exchange(ctx context.Context, v url.Values) (tokens, error) {
	var issued tokens
	err := s.transact(ctx, func(d *storage.GrantTransaction, now int64) error {
		g := d.Grant
		if v.Get("grant_type") == "authorization_code" {
			digest := sha256.Sum256([]byte(v.Get("code")))
			if g != nil && equal(digest, g.ConsumedCode) {
				s.invalidate(d)
				return nil
			}
			var proof *string
			if v.Has("code_verifier") {
				proof = &v["code_verifier"][0]
			}
			a, ok := s.pairing.Consume(digest, s.pairing.clientID, v.Get("redirect_uri"), proof)
			if !ok {
				return errUnchanged
			}
			s.cancelRequests(ErrDenied)
			g = &storage.Grant{Binding: a.Binding, Generation: a.Generation, ConsumedCode: a.Digest}
			d.Grant = g
		} else {
			if g == nil {
				return errUnchanged
			}
			digest := sha256.Sum256([]byte(v.Get("refresh_token")))
			if d.Spent(digest) {
				s.invalidate(d)
				return nil
			}
			if !equal(digest, g.Refresh) {
				return errUnchanged
			}
			if d.Full() {
				s.invalidate(d)
				return nil
			}
		}
		issued = tokens{Access: opaque(), Refresh: opaque(), Type: "Bearer", Expires: int(accessLifetime / time.Second)}
		g.Access = sha256.Sum256([]byte(issued.Access))
		g.Refresh = sha256.Sum256([]byte(issued.Refresh))
		g.AccessExpires = now + int64(issued.Expires)
		g.RefreshExpires = now + int64(refreshLifetime/time.Second)
		return nil
	})
	if err != nil {
		return tokens{}, err
	}
	return issued, nil
}
