//go:build unix

package brokerclient

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/brokerproto"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

// --- Permit, orphan, and /revoke counter tracker (ADR-0007 §5.3) ---

type activeAction struct {
	generation    storage.Digest
	access        storage.Digest
	budgetExpires time.Time
	sendCancel    func()
	done          chan struct{}
	doneOnce      sync.Once

	mu               sync.Mutex
	actionID         string
	hasHAPermit      bool
	postWriteGranted bool
	permitTTL        time.Duration
}

func (a *activeAction) bindActionID(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.actionID == "" {
		a.actionID = id
	}
	return a.actionID == id
}

func (a *activeAction) finish() {
	a.doneOnce.Do(func() { close(a.done) })
}

func (a *activeAction) matches(gen, access storage.Digest) bool {
	if gen != (storage.Digest{}) && a.generation != gen {
		return false
	}
	if access != (storage.Digest{}) && a.access != access {
		return false
	}
	return true
}

type retainedPermit struct {
	generation    storage.Digest
	access        storage.Digest
	actionID      string
	handedOff     bool // true => handed_off_in_flight; false => uncertain_in_flight
	budgetExpires time.Time
	permitTTL     time.Duration
	clearAt       time.Time // set to now+permitTTL on first Broker frame AFTER budgetExpires
}

func (r *retainedPermit) matches(gen, access storage.Digest) bool {
	if gen != (storage.Digest{}) && r.generation != gen {
		return false
	}
	if access != (storage.Digest{}) && r.access != access {
		return false
	}
	return true
}

type permitTracker struct {
	nowFn     func() time.Time
	drainWait time.Duration

	mu       sync.Mutex
	active   map[*activeAction]struct{}
	retained []*retainedPermit
}

func newPermitTracker(nowFn func() time.Time, drainWait time.Duration) *permitTracker {
	return &permitTracker{
		nowFn:     nowFn,
		drainWait: drainWait,
		active:    make(map[*activeAction]struct{}),
	}
}

func (t *permitTracker) register(gen, access storage.Digest, budgetExpires time.Time, sendCancel func()) *activeAction {
	a := &activeAction{
		generation:    gen,
		access:        access,
		budgetExpires: budgetExpires,
		sendCancel:    sendCancel,
		done:          make(chan struct{}),
		permitTTL:     brokerproto.DefaultPermitTTL,
	}
	t.mu.Lock()
	t.active[a] = struct{}{}
	t.mu.Unlock()
	return a
}

func (t *permitTracker) recordPermit(a *activeAction, actionID string, isPostWrite bool, ttl time.Duration) {
	a.mu.Lock()
	if a.actionID == "" {
		a.actionID = actionID
	}
	a.hasHAPermit = true
	if isPostWrite {
		a.postWriteGranted = true
	}
	if ttl > a.permitTTL {
		a.permitTTL = ttl
	}
	a.mu.Unlock()
}

func (t *permitTracker) resolve(a *activeAction, actionID string, handedOff bool, now time.Time) {
	a.mu.Lock()
	if actionID == "" {
		actionID = a.actionID
	}
	ttl := a.permitTTL
	a.mu.Unlock()

	t.mu.Lock()
	delete(t.active, a)
	t.retained = slices.DeleteFunc(t.retained, func(r *retainedPermit) bool {
		return actionID != "" && r.actionID == actionID && !r.handedOff
	})
	if handedOff {
		t.retained = append(t.retained, &retainedPermit{
			generation:    a.generation,
			access:        a.access,
			actionID:      actionID,
			handedOff:     true,
			budgetExpires: a.budgetExpires,
			permitTTL:     ttl,
		})
	}
	t.pruneLocked(now)
	t.mu.Unlock()
	a.finish()
}

func (t *permitTracker) orphan(a *activeAction, now time.Time) {
	a.mu.Lock()
	hasHA := a.hasHAPermit
	actionID := a.actionID
	ttl := a.permitTTL
	a.mu.Unlock()

	t.mu.Lock()
	delete(t.active, a)
	if hasHA {
		t.retained = append(t.retained, &retainedPermit{
			generation:    a.generation,
			access:        a.access,
			actionID:      actionID,
			handedOff:     false,
			budgetExpires: a.budgetExpires,
			permitTTL:     ttl,
		})
	}
	t.pruneLocked(now)
	t.mu.Unlock()
	a.finish()
}

// OnBrokerFrame implements ADR-0007 §5.3 item 4: an orphaned permit or /revoke
// count is cleared permitTTL after the first Broker frame (snapshot or heartbeat)
// received once the action budget has expired.
func (t *permitTracker) OnBrokerFrame(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, r := range t.retained {
		if r.clearAt.IsZero() && !now.Before(r.budgetExpires) {
			r.clearAt = now.Add(r.permitTTL)
		}
	}
	t.pruneLocked(now)
}

func (t *permitTracker) pruneLocked(now time.Time) {
	t.retained = slices.DeleteFunc(t.retained, func(r *retainedPermit) bool {
		return !r.clearAt.IsZero() && !now.Before(r.clearAt)
	})
}

func (t *permitTracker) Cancel(gen, access storage.Digest) {
	t.mu.Lock()
	var fns []func()
	for a := range t.active {
		if a.matches(gen, access) && a.sendCancel != nil {
			fns = append(fns, a.sendCancel)
		}
	}
	t.mu.Unlock()
	for _, fn := range fns {
		go fn()
	}
}

func (t *permitTracker) Drain(ctx context.Context, gen, access storage.Digest) oauth.DrainReport {
	t.mu.Lock()
	var waiters []*activeAction
	for a := range t.active {
		if !a.matches(gen, access) {
			continue
		}
		if a.sendCancel != nil {
			go a.sendCancel()
		}
		a.mu.Lock()
		hasHA := a.hasHAPermit
		a.mu.Unlock()
		if hasHA {
			waiters = append(waiters, a)
		}
	}
	t.mu.Unlock()

	if len(waiters) > 0 {
		waitCtx, cancel := context.WithTimeout(ctx, t.drainWait)
		for _, a := range waiters {
			select {
			case <-a.done:
			case <-waitCtx.Done():
			}
		}
		cancel()
	}

	now := t.nowFn()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(now)

	var rep oauth.DrainReport
	seenID := make(map[string]bool)
	addID := func(id string) {
		if id != "" && !seenID[id] {
			seenID[id] = true
			rep.ActionIDs = append(rep.ActionIDs, id)
		}
	}
	for _, r := range t.retained {
		if !r.matches(gen, access) {
			continue
		}
		if r.handedOff {
			rep.HandedOff++
		} else {
			rep.Uncertain++
		}
		addID(r.actionID)
	}
	for a := range t.active {
		if !a.matches(gen, access) {
			continue
		}
		a.mu.Lock()
		hasHA := a.hasHAPermit
		aid := a.actionID
		a.mu.Unlock()
		if hasHA {
			rep.Uncertain++
			addID(aid)
		}
	}
	return rep
}
