package homeassistant

import (
	"encoding/json"
	"slices"
	"sync"
)

// The stream can lag several completed REST calls. Keep the outstanding
// targets in dispatch order, separately from the immutable HA snapshots.
// A new subscription supplies a fresh full snapshot and resets this history.
type targetTracker struct {
	sync.Mutex
	generation int64
	byEntity   map[string]*targetHistory
}

type targetHistory struct {
	pending []*targetWrite // completed writes still awaiting a stream report
	latest  *targetWrite   // planning override until the stream catches up
	active  *targetWrite   // current call, including any readback
}

type targetWrite struct {
	target    json.Number
	confirmed bool
	report    targetReport
}

type targetReport uint8

const (
	noReport targetReport = iota
	matchingReport
	independentReport // conflict with no older writes outstanding
	ambiguousReport   // conflict while earlier reports are still pending
)

// Never discard an outstanding write to make room for a new one. An
// eviction would let its delayed echo masquerade as a fresh observation.
const maxPendingTargets = 64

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
	if h.active != nil || len(h.pending) >= maxPendingTargets {
		return nil, false
	}
	h.active = &targetWrite{target: target}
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
	if w.report != matchingReport {
		h.pending = append(h.pending, w)
	}
	if w.report == independentReport {
		// Use the independent live target, but keep this write in the
		// queue in case its echo arrives during a subsequent command.
		h.latest = nil
		return
	}
	w.confirmed = w.report == matchingReport || w.report == noReport && (result == ServiceChange || result == Readback)
	h.latest = w
}

// observe runs under the same lock as publication. Match the oldest
// outstanding occurrence first, including when a setpoint is reused.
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
		e := next.entities[id]
		i := slices.IndexFunc(h.pending, func(w *targetWrite) bool { return reports(e, w.target) })
		if i >= 0 {
			w := h.pending[i]
			h.pending = slices.Delete(h.pending, i, i+1)
			w.report, w.confirmed = matchingReport, true
			continue
		}
		if w := h.active; w != nil {
			switch {
			case reports(e, w.target):
				w.report = matchingReport
			case len(h.pending) == 0:
				w.report = independentReport
			default:
				w.report = ambiguousReport
			}
		}
		if len(h.pending) == 0 {
			h.latest = nil
		} else if h.latest != nil {
			// A target unrelated to any outstanding write has no reliable
			// ordering against a still-pending REST result.
			h.latest.confirmed = reports(e, h.latest.target)
		}
	}
}
