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

// DrainReport summarizes Broker-confirmed action cancellation after a grant
// invalidation or bearer supersession (ADR-0007 §5.3).
type DrainReport struct {
	HandedOff int      `json:"handed_off_in_flight"`
	Uncertain int      `json:"uncertain_in_flight"`
	ActionIDs []string `json:"action_ids,omitempty"`
}

// BrokerHooks integrates optional Broker confirmation and active action drain
// into OAuth grant lifecycle transitions (nil in direct v1 mode).
type BrokerHooks struct {
	Confirm  func() (storage.Digest, bool)
	OnCancel func(generation, access storage.Digest)
	OnDrain  func(ctx context.Context, generation, access storage.Digest) DrainReport
	OnWarn   func(reason string, report DrainReport)
}

// Service serializes grant changes and bearer admission. Pairing has its
// own short lock so stopping browser admission never waits for disk I/O.
type Service struct {
	pairing  *Pairing
	skillID  string
	secret   [32]byte
	store    grantStore
	hooks    BrokerHooks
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

// SetBrokerHooks attaches optional Broker confirmation and cancel/drain hooks.
func (s *Service) SetBrokerHooks(h BrokerHooks) {
	s.mu.Lock()
	s.hooks = h
	s.mu.Unlock()
	if h.Confirm != nil {
		s.pairing.SetConfirmCheck(func() ([32]byte, bool) {
			b, ok := h.Confirm()
			return [32]byte(b), ok
		})
	}
}

func (s *Service) currentBinding() (storage.Digest, bool) {
	if s.hooks.Confirm != nil {
		return s.hooks.Confirm()
	}
	return storage.Digest(s.pairing.Binding()), true
}

func (s *Service) notifyCancel(gen, access storage.Digest) {
	if s.hooks.OnCancel != nil {
		s.hooks.OnCancel(gen, access)
	}
}

func (s *Service) drainAfter(ctx context.Context, gen, access storage.Digest) DrainReport {
	if s.hooks.OnDrain == nil {
		return DrainReport{}
	}
	return s.hooks.OnDrain(ctx, gen, access)
}

func (s *Service) warnDrain(reason string, rep DrainReport) {
	if s.hooks.OnWarn != nil {
		s.hooks.OnWarn(reason, rep)
	}
}

// SetBinding updates the active installation binding (used on Broker confirmation).
func (s *Service) SetBinding(b storage.Digest) {
	s.pairing.SetBinding([32]byte(b))
}

// ClosePairing closes any open pairing window or pending code on Broker disconnect.
func (s *Service) ClosePairing() {
	s.pairing.CloseWindow()
}

func (*Service) String() string { return "[redacted]" }

// GoString protects credential digests in diagnostics.
func (*Service) GoString() string { return "[redacted]" }

// LogValue protects credential digests in structured logs.
func (*Service) LogValue() slog.Value { return slog.StringValue("[redacted]") }

var (
	errUnchanged              = errors.New("no grant change")
	errTemporarilyUnavailable = errors.New("broker installation unconfirmed")
)

// Once a decision has been made, a disconnected peer cannot cancel the
// durable recording of a spent credential or the revocation it triggered.
func (s *Service) transact(ctx context.Context, change func(*storage.GrantTransaction, int64) error) error {
	s.mu.Lock()
	var autoRevoked bool
	var autoGen storage.Digest
	err := s.transactLocked(ctx, func(d *storage.GrantTransaction, now int64) error {
		return change(d, now)
	}, &autoRevoked, &autoGen)
	s.mu.Unlock()
	if autoRevoked {
		if rep := s.drainAfter(ctx, autoGen, storage.Digest{}); rep.HandedOff > 0 || rep.Uncertain > 0 {
			s.warnDrain("grant_expired_or_rebound", rep)
		}
	}
	return err
}

// OpenPairing orders private admission with expiry and revocation. An overdue
// grant must finish its durable invalidation before a fresh window can exist.
func (s *Service) OpenPairing(ctx context.Context) string {
	b, ok := s.currentBinding()
	if !ok {
		return ""
	}
	s.pairing.SetBinding([32]byte(b))
	s.mu.Lock()
	var autoRevoked bool
	var autoGen storage.Digest
	err := s.transactLocked(ctx, func(*storage.GrantTransaction, int64) error { return errUnchanged }, &autoRevoked, &autoGen)
	s.mu.Unlock()
	if autoRevoked {
		if rep := s.drainAfter(ctx, autoGen, storage.Digest{}); rep.HandedOff > 0 || rep.Uncertain > 0 {
			s.warnDrain("grant_expired_or_rebound", rep)
		}
	}
	if err != nil || ctx.Err() != nil {
		return ""
	}
	return s.pairing.Open()
}

func (s *Service) transactLocked(ctx context.Context, change func(*storage.GrantTransaction, int64) error, autoRevoked *bool, autoGen *storage.Digest) error {
	if s.stopped {
		return storage.ErrInvalid
	}
	curBinding := storage.Digest(s.pairing.Binding())
	err := s.store.UpdateGrant(context.WithoutCancel(ctx), func(d *storage.GrantTransaction) error {
		now := s.pairing.now().Unix()
		if g := d.Grant; g != nil && (g.RefreshExpires <= now || (curBinding != (storage.Digest{}) && g.Binding != curBinding)) {
			if autoRevoked != nil {
				*autoRevoked = true
			}
			if autoGen != nil {
				*autoGen = g.Generation
			}
			s.invalidate(d)
			return nil
		}
		return change(d, now)
	})
	if errors.Is(err, errUnchanged) {
		return nil
	}
	if errors.Is(err, errTemporarilyUnavailable) {
		return err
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
	var gen storage.Digest
	if d.Grant != nil {
		gen = d.Grant.Generation
	}
	s.notifyCancel(gen, storage.Digest{})
	s.cancelRequests(ErrDenied)
	s.pairing.mu.Lock()
	s.pairing.clearLocked()
	s.pairing.mu.Unlock()
	d.Grant = nil
}

// RevokeLocal also discards pending pairing when there is no durable link.
func (s *Service) RevokeLocal(ctx context.Context) error {
	_, err := s.RevokeLocalWithReport(ctx)
	return err
}

// RevokeLocalWithReport revokes any local grant and pairing window, triggers
// Broker cancellation, and returns the bounded Broker-confirmed DrainReport.
func (s *Service) RevokeLocalWithReport(ctx context.Context) (DrainReport, error) {
	err := s.transact(ctx, func(tx *storage.GrantTransaction, _ int64) error {
		linked := tx.Grant != nil
		s.invalidate(tx)
		if !linked {
			return errUnchanged
		}
		return nil
	})
	if err != nil {
		return DrainReport{}, err
	}
	rep := s.drainAfter(ctx, storage.Digest{}, storage.Digest{})
	if rep.HandedOff > 0 || rep.Uncertain > 0 {
		s.warnDrain("revoke_local", rep)
	}
	return rep, nil
}

// RevokeForBindingChange handles a confirmed B28 installation_fp change by
// closing pairing, revoking any existing grant bound to a different
// installation, updating pairing's binding, and draining in-flight Broker work.
func (s *Service) RevokeForBindingChange(ctx context.Context, newBinding storage.Digest) (DrainReport, error) {
	s.mu.Lock()
	err := s.transactLocked(ctx, func(tx *storage.GrantTransaction, _ int64) error {
		if tx.Grant == nil || tx.Grant.Binding == newBinding {
			s.pairing.CloseWindow()
			return errUnchanged
		}
		s.invalidate(tx)
		return nil
	}, nil, nil)
	if err == nil {
		s.pairing.SetBinding([32]byte(newBinding))
	}
	s.mu.Unlock()
	if err != nil {
		return DrainReport{}, err
	}
	rep := s.drainAfter(ctx, storage.Digest{}, storage.Digest{})
	if rep.HandedOff > 0 || rep.Uncertain > 0 {
		s.warnDrain("installation_changed", rep)
	}
	return rep, nil
}

// Revoke ends only the expected generation. A late completion from an old
// family must leave a replacement and any new browser transaction intact.
func (s *Service) Revoke(ctx context.Context, generation storage.Digest) error {
	revoked := false
	err := s.transact(ctx, func(d *storage.GrantTransaction, _ int64) error {
		if d.Grant == nil || d.Grant.Generation != generation {
			return errUnchanged
		}
		revoked = true
		s.invalidate(d)
		return nil
	})
	if err != nil {
		return err
	}
	if revoked {
		if rep := s.drainAfter(ctx, generation, storage.Digest{}); rep.HandedOff > 0 || rep.Uncertain > 0 {
			s.warnDrain("revoke_generation", rep)
		}
	}
	return nil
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
	var (
		issued      tokens
		drainNeeded bool
		drainGen    storage.Digest
		drainAccess storage.Digest
		drainReason string
	)
	err := s.transact(ctx, func(d *storage.GrantTransaction, now int64) error {
		g := d.Grant
		if v.Get("grant_type") == "authorization_code" {
			digest := sha256.Sum256([]byte(v.Get("code")))
			if g != nil && equal(digest, g.ConsumedCode) {
				drainNeeded, drainGen, drainReason = true, g.Generation, "code_replay"
				s.invalidate(d)
				return nil
			}
			curBinding, confirmed := s.currentBinding()
			if !confirmed {
				return errTemporarilyUnavailable
			}
			var proof *string
			if v.Has("code_verifier") {
				proof = &v["code_verifier"][0]
			}
			a, ok := s.pairing.Consume(digest, s.pairing.clientID, v.Get("redirect_uri"), proof)
			if !ok {
				return errUnchanged
			}
			if a.Binding != curBinding {
				return errTemporarilyUnavailable
			}
			if g != nil {
				drainNeeded, drainGen, drainReason = true, g.Generation, "link_replacement"
				s.notifyCancel(g.Generation, storage.Digest{})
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
				drainNeeded, drainGen, drainReason = true, g.Generation, "refresh_replay"
				s.invalidate(d)
				return nil
			}
			if !equal(digest, g.Refresh) {
				return errUnchanged
			}
			if d.Full() {
				drainNeeded, drainGen, drainReason = true, g.Generation, "replay_table_full"
				s.invalidate(d)
				return nil
			}
			curBinding, confirmed := s.currentBinding()
			if !confirmed || g.Binding != curBinding {
				return errTemporarilyUnavailable
			}
			drainNeeded, drainGen, drainAccess, drainReason = true, g.Generation, g.Access, "token_rotation"
			s.notifyCancel(g.Generation, g.Access)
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
	if drainNeeded {
		if rep := s.drainAfter(ctx, drainGen, drainAccess); rep.HandedOff > 0 || rep.Uncertain > 0 {
			s.warnDrain(drainReason, rep)
		}
	}
	return issued, nil
}
