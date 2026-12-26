package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

var (
	errUnconfirmedMapping = errors.New("broker mapping unconfirmed")
	errConflict           = errors.New("action request conflict")
	errReplay             = errors.New("action already reserved")
	errUnchangedActions   = errors.New("no action changes")
)

type actionKey struct{ generation, request storage.Digest }

// Never persist user-supplied identifiers. A missing device also contributes
// to the fingerprint so adding it later cannot turn a retry into a write.
func deviceKey(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

func (a *adapter) actionMapping(results map[string]storage.Outcome) storage.Digest {
	_, bindings := a.actionBindings()
	return a.actionMappingWith(results, bindings)
}

func (a *adapter) actionMappingWith(results map[string]storage.Outcome, bindings map[string]storage.Digest) storage.Digest {
	fingerprints := make(map[string]string, len(results))
	for _, d := range a.reg.Devices() {
		key := deviceKey(d.ID())
		if _, ok := results[key]; ok {
			fp := d.Fingerprint()
			if a.backend.UsesBrokerMappings() {
				if bfp, ok := bindings[d.ID()]; ok {
					fp += ":" + hex.EncodeToString(bfp[:])
				}
			}
			fingerprints[key] = fp
		}
	}
	h := sha256.New()
	for _, key := range slices.Sorted(maps.Keys(results)) {
		h.Write([]byte(key))
		h.Write([]byte(fingerprints[key]))
		h.Write([]byte{0})
	}
	return storage.Digest(h.Sum(nil))
}

func expired(r storage.Request, now time.Time) bool {
	return !now.Before(time.Unix(r.Expires, int64(r.ExpiresNanos)))
}

// Startup runs before admission. A new HA subscription supplies the fresh
// snapshot. Never infer success or resubmit a delta from a pending record.
func (a *adapter) restoreActions(ctx context.Context) error {
	err := a.store.Update(ctx, func(d *storage.Data) error {
		now := time.Now()
		n := len(d.Requests)
		d.Requests = slices.DeleteFunc(d.Requests, func(r storage.Request) bool { return expired(r, now) })
		changed := n != len(d.Requests)
		for i, r := range d.Requests {
			if r.Discarded {
				continue
			}
			// In Broker mode before Broker confirms mapping_fp on /v1/stream,
			// defer mapping-change discard until reconcileBrokerSnapshot runs,
			// while still closing any crash-interrupted Pending entries.
			if !a.backend.UsesBrokerMappings() && (len(r.Results) == 0 || r.Mapping != a.actionMapping(r.Results)) {
				d.Requests[i] = storage.Request{ID: r.ID, Expires: r.Expires, ExpiresNanos: r.ExpiresNanos, Discarded: true}
				changed = true
			} else if r.Pending {
				// Even a partially filled batch cannot prove completion.
				for key := range r.Results {
					r.Results[key] = uncertain
				}
				d.Requests[i].Pending = false
				changed = true
			}
		}
		if !changed {
			return errUnchangedActions
		}
		return nil
	})
	if errors.Is(err, errUnchangedActions) {
		return nil
	}
	return err
}

// The grant and ledger share the store writer. Never acquire the OAuth
// service lock here. Rotation changes the bearer without canceling ctx.
func (a *adapter) reserveAction(ctx context.Context, id oauth.Identity, req *storage.Request) error {
	return a.store.Update(ctx, func(d *storage.Data) error {
		now := time.Now()
		if !id.AllowsUser(d.Grant, now.Unix()) {
			return oauth.ErrDenied
		}
		if err := a.backend.CheckActionMapping(*req); err != nil {
			return err
		}
		d.Requests = slices.DeleteFunc(d.Requests, func(r storage.Request) bool {
			if !expired(r, now) {
				return false
			}
			_, busy := a.actions.Load(actionKey{id.Generation, r.ID})
			return !busy || r.ID == req.ID
		})
		for _, r := range d.Requests {
			if r.ID != req.ID {
				continue
			}
			if r.Discarded || r.Payload != req.Payload || r.Mapping != req.Mapping {
				return errConflict
			}
			req.Pending = r.Pending
			if !r.Pending {
				req.Results = r.Results
			}
			return errReplay
		}
		// DEVICE_UNREACHABLE is the longest allowed result. Clearing the
		// pending marker also shrinks the encoding. The normal store quota
		// check therefore reserves the entire final result before any HA call.
		deadline := now.Add(10 * time.Minute)
		req.Expires, req.ExpiresNanos = deadline.Unix(), deadline.Nanosecond()
		req.Pending = true
		d.Requests = append(d.Requests, *req)
		return nil
	})
}

// A lost stream suspends the current result. Only a confirmed mapping
// mismatch proves the request belongs to a different device.
func (a *adapter) checkActionMapping(req storage.Request) error {
	_, bindings := a.actionBindings()
	if bindings == nil {
		return errUnconfirmedMapping
	}
	if req.Mapping != a.actionMappingWith(req.Results, bindings) {
		return errConflict
	}
	return nil
}

func (a *adapter) finishAction(ctx context.Context, id oauth.Identity, req storage.Request) error {
	return a.store.Update(ctx, func(d *storage.Data) error {
		if !id.AllowsUser(d.Grant, time.Now().Unix()) {
			return oauth.ErrDenied
		}
		for i, r := range d.Requests {
			if r.ID == req.ID && r.Discarded {
				return errConflict
			}
			if r.ID == req.ID && r.Pending && r.Expires == req.Expires && r.ExpiresNanos == req.ExpiresNanos && r.Mapping == req.Mapping && r.Payload == req.Payload {
				req.Pending = false
				d.Requests[i] = req
				return nil
			}
		}
		return storage.ErrInvalid
	})
}

// Coalesce simultaneous deliveries before consulting durable state. The
// waiter must still recheck its own credential, payload and mapping.
func (a *adapter) acquireAction(ctx context.Context, key actionKey) (func(), error) {
	done := make(chan struct{})
	for {
		previous, loaded := a.actions.LoadOrStore(key, done)
		if !loaded {
			return func() { a.actions.Delete(key); close(done) }, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-previous.(chan struct{}):
		}
	}
}
