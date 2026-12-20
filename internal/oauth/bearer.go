package oauth

import (
	"context"
	"crypto/sha256"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

// Identity binds a user request to the exact access grant admitted. A future
// write must recheck this authority at handoff, including after any wait.
type Identity struct {
	Binding, Generation storage.Digest
	access              storage.Digest
}

func (Identity) String() string { return "[redacted]" }

// GoString hides credential digests in diagnostics.
func (Identity) GoString() string { return "[redacted]" }

// LogValue hides credential digests in structured logs.
func (Identity) LogValue() slog.Value { return slog.StringValue("[redacted]") }

func (s *Service) admit(ctx context.Context, id *Identity, cancel context.CancelFunc) (bool, error) {
	var allowed bool
	err := s.transact(ctx, func(tx *storage.GrantTransaction, now int64) error {
		g := tx.Grant
		if g != nil && equal(id.access, g.Access) && now < g.AccessExpires && ctx.Err() == nil {
			id.Binding, id.Generation = g.Binding, g.Generation
			s.requests[id] = cancel
			allowed = true
		}
		return errUnchanged
	})
	return allowed, err
}

// User protects each user route with a generation-scoped cancellation hook.
func (s *Service) User(next func(http.ResponseWriter, *http.Request, Identity)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			q, err := url.ParseQuery(r.URL.RawQuery)
			if err != nil || q.Has("access_token") {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		scheme, value, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		if ok && strings.EqualFold(scheme, "Bearer") && len(value) == 43 && len(r.Header.Values("Authorization")) == 1 {
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			id := &Identity{access: sha256.Sum256([]byte(value))}
			allowed, err := s.admit(ctx, id, cancel)
			if err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if allowed {
				defer func() { s.mu.Lock(); delete(s.requests, id); s.mu.Unlock() }()
				r.Header.Del("Authorization")
				next(w, r.WithContext(ctx), *id)
				return
			}
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(http.StatusUnauthorized)
	}
}
