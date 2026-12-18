package homeassistant

import (
	"encoding/json"
	"maps"
	"sync"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

// maxReplayEchoes bounds per-subscription tracking of previously sent or
// uncertain targets. Once exceeded, any target on the same subscription is
// treated as a possible delayed WS echo until reconnect.
const maxReplayEchoes = 64

type wsReport uint8

const (
	wsNone wsReport = iota
	wsMatched
	wsConflicted
)

type confirmSource uint8

const (
	confirmNone confirmSource = iota
	confirmREST
	confirmStream
)

type activeWrite struct {
	gen                  int64
	plan                 thermostat.Plan
	target               json.Number // canonical decimal target
	mode                 string      // active HVAC mode at planning ("heat" or "cool")
	allowWS              bool        // false if WS match could be a delayed echo
	startedWithRestAhead bool        // immutable record for ambiguity transition on finish
	hadRestAhead         bool        // consumed once if the stream catches up with priorRestTarget
	priorRestTarget      json.Number
	wsStatus             wsReport
	wsRevoked            bool
	notify               chan struct{}
}

func (w *activeWrite) signal() {
	select {
	case w.notify <- struct{}{}:
	default:
	}
}

// thermostatState holds the orthogonal runtime state for one writable
// thermostat entity. Lock ordering is always: execLock -> stream.dispatch -> mu.
type thermostatState struct {
	// Per-thermostat execution serialization.
	execLock chan struct{}

	mu sync.Mutex

	// 1. Subscription generation (resets per-subscription fields on reconnect).
	subGen int64

	// 2. Target certainty layer.
	restAhead       bool
	restTarget      json.Number
	targetAmbiguous bool
	replayTargets   map[string]struct{}
	replayOverflow  bool
	inFlight        *activeWrite

	// 3. Eligibility layer.
	eligibilityRevoked bool

	// 4. Limits layer.
	limits          device.Limits
	approved        thermostat.Approval
	corruptApproval bool
	verifiedGen     int64
	unitRev         uint64 // invalidates pending work even if Celsius is restored on the same subscription
	gridBlocked     bool
}

func newThermostatState(limits device.Limits) *thermostatState {
	return &thermostatState{
		execLock: make(chan struct{}, 1),
		limits:   limits,
	}
}

func (ts *thermostatState) currentApproval() thermostat.Approval {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.approved
}

func (ts *thermostatState) restoreApproval(a thermostat.Approval) error {
	valid, err := a.Validate(ts.limits)
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if err != nil {
		ts.corruptApproval = true
		ts.approved = thermostat.Approval{}
		return err
	}
	ts.corruptApproval = false
	ts.approved = valid
	return nil
}

func celsiusSnapshot(e *climate.Entity) thermostat.Snapshot {
	if e == nil {
		return thermostat.Snapshot{}
	}
	return thermostat.Snapshot{
		Current:    true,
		Unit:       device.Temperature.Unit().HA,
		State:      e.State,
		Attributes: e.Attributes,
	}
}

func strictFullSnapshot(e *climate.Entity) thermostat.Snapshot {
	if e == nil {
		return thermostat.Snapshot{}
	}
	return thermostat.Snapshot{
		Current:    true,
		Confirmed:  true,
		Unit:       device.Temperature.Unit().HA,
		State:      e.State,
		Attributes: maps.Clone(e.Attributes),
	}
}

// mergePartialREST combines explicitly provided REST fields with omitted
// optional metadata from the live compatible snapshot of the same subscription.
// Explicit null or invalid REST fields always overwrite the live snapshot, and
// attributes.temperature is never inherited from the live snapshot.
func mergePartialREST(live, rest *climate.Entity) thermostat.Snapshot {
	attrs := make(map[string]json.RawMessage)
	if live != nil {
		maps.Copy(attrs, live.Attributes)
	}
	maps.Copy(attrs, rest.Attributes)
	if raw, ok := rest.Attributes["temperature"]; ok {
		attrs["temperature"] = raw
	} else {
		delete(attrs, "temperature")
	}
	return thermostat.Snapshot{
		Current:    true,
		Confirmed:  true,
		Unit:       device.Temperature.Unit().HA,
		State:      rest.State,
		Attributes: attrs,
	}
}

func (ts *thermostatState) observeLimitsLocked(view thermostat.Snapshot) (gridBlocked bool, supportErr error) {
	if ts.corruptApproval {
		return true, thermostat.ErrApproval
	}
	next, blocked, supportErr := thermostat.EvaluateLimits(ts.limits, ts.approved, view)
	ts.approved = next
	ts.gridBlocked = blocked
	return blocked, supportErr
}

func (ts *thermostatState) recordReplayLocked(target json.Number) {
	if target == "" || ts.replayOverflow {
		return
	}
	if ts.replayTargets == nil {
		ts.replayTargets = make(map[string]struct{})
	}
	key := string(target)
	if _, exists := ts.replayTargets[key]; exists {
		return
	}
	if len(ts.replayTargets) >= maxReplayEchoes {
		ts.replayTargets = nil
		ts.replayOverflow = true
		return
	}
	ts.replayTargets[key] = struct{}{}
}

func (ts *thermostatState) couldBeReplayLocked(target json.Number) bool {
	if ts.replayOverflow {
		return true
	}
	_, exists := ts.replayTargets[string(target)]
	return exists
}

// onPublish runs under stream.dispatch.Lock() before stream.latest is swapped.
func (ts *thermostatState) onPublish(entity string, next *liveSnapshot) {
	ts.mu.Lock()
	defer ts.mu.Unlock()

	if next == nil {
		// Stream disconnected: wake any waiting confirmation; preserve limits.
		ts.verifiedGen = 0
		if ts.inFlight != nil {
			ts.inFlight.signal()
		}
		return
	}

	if next.generation != ts.subGen {
		// New subscription generation resets per-subscription state.
		ts.subGen = next.generation
		ts.restAhead = false
		ts.restTarget = ""
		ts.targetAmbiguous = false
		ts.replayTargets = nil
		ts.replayOverflow = false
		ts.eligibilityRevoked = false
		ts.gridBlocked = false
		if ts.inFlight != nil {
			ts.inFlight.signal()
		}
		return
	}

	ev, touched := next.events[entity]
	if !touched || !ev.controlChanged {
		return
	}
	e := next.entities[entity]

	if ts.verifiedGen == next.generation {
		w := ts.inFlight
		writing := w != nil && w.gen == next.generation
		eligible := false
		if e != nil {
			view := celsiusSnapshot(e)
			blocked, supportErr := ts.observeLimitsLocked(view)
			eligible = !blocked && supportErr == nil && (e.State == "heat" || e.State == "cool")
			// A patch can inherit stale fields from before a 404 or shutdown.
			// Require fresh, valid controls in one event to restore eligibility.
			if ts.eligibilityRevoked && eligible && ev.controlFieldsReported && (ev.stepReported || ts.limits.Step != "") {
				if _, valid := view.CanonicalTarget(); valid {
					ts.eligibilityRevoked = false
				}
			}
		}
		// During normal operation Prepare handles off/on directly. Once a
		// write is in doubt a partial pre-read must not bypass a conflict.
		modeChanged := writing && e != nil && e.State != w.mode
		if modeChanged || (writing || ts.targetAmbiguous) && !eligible {
			ts.eligibilityRevoked = true
		}
		if writing && (ts.eligibilityRevoked || !w.plan.TargetAllowed(ts.approved)) {
			w.wsRevoked = true
		}
	}

	if ev.targetReported {
		if w := ts.inFlight; w != nil && w.gen == next.generation {
			view := celsiusSnapshot(e)
			switch {
			case e == nil || e.State != w.mode:
				// A mode switch or removal excludes success for good (ADR-0002).
				w.wsStatus = wsConflicted
				w.wsRevoked = true
			case view.ReportsTarget(w.target):
				// The latest ordered target on this subscription decides (ADR-0002).
				w.wsStatus = wsMatched
			case w.wsStatus == wsNone && w.hadRestAhead && view.ReportsTarget(w.priorRestTarget):
				// Forgive at most one catch-up echo from the earlier REST-confirmed
				// write; finishWrite still enters target ambiguity (ADR-0002).
				w.hadRestAhead = false
			default:
				w.wsStatus = wsConflicted
			}
		}
		// Resolve the earlier write independently of the current attempt.
		// Even a rejected or unsent attempt can overlap a manual change.
		if ts.restAhead {
			if !celsiusSnapshot(e).ReportsTarget(ts.restTarget) {
				ts.targetAmbiguous = true
			}
			ts.restAhead = false
			ts.restTarget = ""
		}
	}

	if ts.inFlight != nil {
		ts.inFlight.signal()
	}
}

func (ts *thermostatState) beginWriteLocked(gen int64, plan thermostat.Plan, mode string) *activeWrite {
	allowWS := true
	if ts.targetAmbiguous {
		allowWS = !ts.couldBeReplayLocked(plan.Target)
	} else if ts.restAhead && plan.Target == ts.restTarget {
		allowWS = false
	}
	w := &activeWrite{
		gen:                  gen,
		plan:                 plan,
		target:               plan.Target,
		mode:                 mode,
		allowWS:              allowWS,
		startedWithRestAhead: ts.restAhead,
		hadRestAhead:         ts.restAhead,
		priorRestTarget:      ts.restTarget,
		notify:               make(chan struct{}, 1),
	}
	ts.inFlight = w
	return w
}

func (ts *thermostatState) finishWrite(w *activeWrite, outcome ActionOutcome, src confirmSource) thermostat.Approval {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.inFlight == w {
		ts.inFlight = nil
	}
	if ts.subGen != w.gen {
		return ts.approved
	}
	if outcome == OutcomeNotSent || outcome == OutcomeRejected {
		// With no uncertain write to reconcile, the next request can use
		// the live mode directly (including DEVICE_OFF) without a pre-read.
		if !ts.targetAmbiguous {
			ts.eligibilityRevoked = false
		}
		return ts.approved
	}

	// Any applied or uncertain target can be echoed later, even if the
	// subscription only becomes ambiguous after this write.
	ts.recordReplayLocked(w.target)
	if outcome == OutcomeUncertain || w.startedWithRestAhead || w.wsStatus == wsConflicted || w.wsRevoked {
		ts.targetAmbiguous = true
	}
	ts.restAhead = !ts.targetAmbiguous && src == confirmREST && w.wsStatus != wsMatched
	ts.restTarget = ""
	if ts.restAhead {
		ts.restTarget = w.target
	}
	return ts.approved
}
