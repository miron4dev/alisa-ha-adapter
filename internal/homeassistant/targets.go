package homeassistant

import (
	"encoding/json"
	"sync"
)

// Track the last REST result separately from the ordered stream. A target
// value is never a write ID. If the two sources disagree, neither an older
// command nor a manual change can be inferred from that value alone.
type targetTracker struct {
	sync.Mutex
	generation int64
	byEntity   map[string]*targetHistory
}

type targetHistory struct {
	latest *targetWrite // nil when planning can use the ordered stream directly
	active *targetWrite
}

type targetWrite struct {
	target    json.Number
	confirmed bool // the POST or a targeted GET confirmed this value
	needsRead bool // REST contradicted write eligibility on this subscription
	overlap   bool // older writes may still precede this target on the stream
	mayRepeat bool // an earlier unresolved write could have the same target
	report    targetReport
}

// A target report alone cannot resolve contradictory REST metadata. A
// report during reconciliation may already have cleared the prior write.
// Restore it only on the same subscription, under the per-device guard.
func (t *targetTracker) requireRead(basis Snapshot, entity string, w *targetWrite) {
	t.Lock()
	defer t.Unlock()
	h := t.byEntity[entity]
	if t.generation != basis.generation || h == nil {
		return
	}
	w.needsRead = true
	if h.active == nil && h.latest == nil {
		h.latest = w
	}
}

func (t *targetTracker) needsRead(entity string) bool {
	t.Lock()
	defer t.Unlock()
	h := t.byEntity[entity]
	return h != nil && h.latest != nil && h.latest.needsRead
}

type targetReport uint8

const (
	noReport targetReport = iota
	matchingReport
	conflictingReport
)

func (t *targetTracker) begin(basis Snapshot, entity string, target json.Number) (*targetWrite, bool) {
	t.Lock()
	defer t.Unlock()
	if basis.generation == 0 || basis.generation != t.generation {
		return nil, false
	}
	h := t.byEntity[entity]
	if h == nil {
		h = new(targetHistory)
		t.byEntity[entity] = h
	}
	if h.active != nil {
		return nil, false
	}
	h.active = &targetWrite{target: target}
	if prior := h.latest; prior != nil {
		h.active.overlap = true
		// Once several writes overlap we no longer know all older targets.
		// Require a fresh read instead of retaining a growing history.
		h.active.mayRepeat = prior.overlap || prior.target == target
	}
	return h.active, true
}

func (t *targetTracker) finish(entity string, w *targetWrite, result Confirmation) {
	t.Lock()
	defer t.Unlock()
	h := t.byEntity[entity]
	if h == nil || h.active != w {
		return // the subscription changed
	}
	h.active = nil
	if result == Rejected {
		return
	}
	w.confirmed = result == ServiceChange || result == Readback
	h.latest = w
	h.syncStream()
}

// Once the stream and the latest REST confirmation agree, every subsequent
// target on this subscription is later, even if it equals an older request.
// With a single uncertain call, a fresh explicit observation supplies the
// current target independently of whether that call took effect. Overlapping
// writes need independent evidence before relative commands can resume.
func (h *targetHistory) syncStream() {
	w := h.latest
	if w == nil || w.needsRead || w.report == noReport {
		return
	}
	aligned := w.confirmed && w.report == matchingReport && !w.mayRepeat
	if aligned || !w.confirmed && !w.overlap {
		h.latest = nil
	}
}

// observe runs under the same lock as publication. Only explicit target
// events participate. A room reading cannot establish a fresh setpoint.
func (t *targetTracker) observe(next *liveSnapshot) {
	if next == nil {
		t.generation, t.byEntity = 0, nil
		return
	}
	if next.generation != t.generation {
		t.generation = next.generation
		t.byEntity = make(map[string]*targetHistory)
		return
	}
	for _, id := range next.targets {
		h := t.byEntity[id]
		if h == nil {
			continue
		}
		for _, w := range []*targetWrite{h.latest, h.active} {
			if w != nil {
				w.report = conflictingReport
				if reports(next.entities[id], w.target) {
					w.report = matchingReport
				}
			}
		}
		h.syncStream()
	}
}
