package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

// Identity binds work to its link and, for user requests, the original bearer.
type Identity struct {
	Binding, Generation storage.Digest
	access              storage.Digest
	callback            bool
}

// AllowsUser checks the original bearer against the grant held by a store
// writer. Network handoffs still require Service.Dispatch.
func (id Identity) AllowsUser(g *storage.Grant, now int64) bool {
	return !id.callback && g != nil && g.Binding == id.Binding && g.Generation == id.Generation &&
		now < g.AccessExpires && now < g.RefreshExpires && equal(id.access, g.Access)
}

// AccessDigest returns the SHA-256 digest of the original bearer token for
// scoping in-flight Broker action cancellation during refresh rotation.
func (id Identity) AccessDigest() storage.Digest { return id.access }

func (Identity) String() string { return "[redacted]" }

// GoString hides credential digests in diagnostics.
func (Identity) GoString() string { return "[redacted]" }

// LogValue hides credential digests in structured logs.
func (Identity) LogValue() slog.Value { return slog.StringValue("[redacted]") }

// Authenticate and apply the decision in one transaction. In particular,
// refresh or replacement cannot slip between checking a bearer and unlink.
func (s *Service) authenticateBearer(w http.ResponseWriter, r *http.Request, accept func(*storage.GrantTransaction) error) bool {
	if r.URL.RawQuery != "" {
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return false
		}
		for key, values := range q {
			if len(values) != 1 || strings.EqualFold(key, "access_token") {
				w.WriteHeader(http.StatusBadRequest)
				return false
			}
		}
	}
	auth := r.Header.Values("Authorization")
	if len(auth) > 1 || len(auth) == 1 && (strings.Contains(auth[0], ",") || len(strings.Fields(auth[0])) > 2) {
		w.WriteHeader(http.StatusBadRequest)
		return false
	}
	scheme, value, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if ok && strings.EqualFold(scheme, "Bearer") && len(value) == 43 {
		access := sha256.Sum256([]byte(value))
		allowed := false
		err := s.transact(r.Context(), func(tx *storage.GrantTransaction, now int64) error {
			g := tx.Grant
			if g == nil || !equal(access, g.Access) || now >= g.AccessExpires || r.Context().Err() != nil {
				return errUnchanged
			}
			allowed = true
			return accept(tx)
		})
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return false
		}
		if allowed {
			r.Header.Del("Authorization")
			return true
		}
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	w.WriteHeader(http.StatusUnauthorized)
	return false
}

func (s *Service) release(id *Identity) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.requests, id)
}

// User protects each user route with a generation-scoped cancellation hook.
func (s *Service) User(next func(http.ResponseWriter, *http.Request, Identity)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithCancelCause(r.Context())
		defer cancel(nil)
		id := new(Identity)
		if s.authenticateBearer(w, r, func(tx *storage.GrantTransaction) error {
			g := tx.Grant
			id.Binding, id.Generation, id.access = g.Binding, g.Generation, g.Access
			s.requests[id] = cancel
			return errUnchanged
		}) {
			defer s.release(id)
			next(w, r.WithContext(ctx), *id)
		}
	}
}

// Unlink acknowledges only a committed revocation. The public envelope
// has already validated the method, request ID and empty body.
func (s *Service) Unlink(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	body, err := json.Marshal(struct {
		RequestID string `json:"request_id"`
	}{r.Header.Get("X-Request-Id")})
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var revokedGen storage.Digest
	if !s.authenticateBearer(w, r, func(tx *storage.GrantTransaction) error {
		if tx.Grant != nil {
			revokedGen = tx.Grant.Generation
		}
		s.invalidate(tx)
		return nil
	}) {
		return
	}
	if rep := s.drainAfter(r.Context(), revokedGen, storage.Digest{}); rep.HandedOff > 0 || rep.Uncertain > 0 {
		s.warnDrain("unlink", rep)
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}
