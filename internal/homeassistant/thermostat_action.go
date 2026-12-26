package homeassistant

import (
	"context"
	"encoding/json"
	"errors"
	"maps"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/haentity"
)

// ActionOutcome separates whether a write may have reached HA from the public
// Yandex error code.
type ActionOutcome uint8

const (
	// OutcomeDone means the target was confirmed (valid no-op, POST, WS, or G).
	OutcomeDone ActionOutcome = iota
	// OutcomeNotSent means the request failed before handing bytes to HA (0 POST).
	OutcomeNotSent
	// OutcomeRejected means HA explicitly refused the service call (POST 401/403/404).
	OutcomeRejected
	// OutcomeUncertain means bytes were handed to HA and the final state is unknown.
	OutcomeUncertain
)

// ActionResult is the typed public outcome of one thermostat action.
type ActionResult struct {
	Outcome   ActionOutcome       // Internal write certainty
	HandedOff bool                // True iff POST bytes entered serviceConn.Write
	Code      string              // Public Yandex error code (empty on OutcomeDone)
	Target    json.Number         // Confirmed target on OutcomeDone
	Approval  thermostat.Approval // Latest valid approval for persistence and discovery
	Err       error               // Sanitized underlying error when not DONE
}

// RestoreApprovals loads persisted thermostat approvals before live HA data is
// processed. Any corrupt approval blocks that thermostat from writing and
// returns thermostat.ErrApproval.
func (c *Client) RestoreApprovals(approvals map[string]thermostat.Approval) error {
	var firstErr error
	for _, d := range c.registry.Devices() {
		entity, _, ok := d.Thermostat()
		if !ok {
			continue
		}
		ts := c.stream.thermostats[entity]
		if a, present := approvals[d.ID()]; present {
			if err := ts.restoreApproval(a); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// VerifySubscriptionUnit reads /api/config over HTTPS and verifies the
// installation temperature unit for the active subscription generation. When
// verified as °C, it immediately evaluates the current live snapshot for all
// thermostats before any command arrives.
func (c *Client) VerifySubscriptionUnit(ctx context.Context, generation int64) (string, error) {
	if generation <= 0 {
		return "", thermostat.ErrUnavailable
	}
	check := c.stream.unitCheck.Add(1)
	unit, err := c.TemperatureUnit(ctx)
	if err != nil {
		return "", err
	}
	// Order verification against publication and the first HTTP write. Never
	// hold dispatch over the network, or let a late check undo a newer one.
	c.stream.dispatch.Lock()
	defer c.stream.dispatch.Unlock()
	live := c.live()
	if live == nil || live.generation != generation || check < c.stream.unitApplied {
		return unit, thermostat.ErrUnavailable
	}
	c.stream.unitApplied = check
	c.stream.unitGen = generation
	c.stream.unit = unit
	for entity, ts := range c.stream.thermostats {
		ts.mu.Lock()
		if unit != device.Temperature.Unit().HA {
			ts.verifiedGen = 0
			ts.unitRev++
			if ts.inFlight != nil {
				ts.inFlight.signal()
			}
		} else {
			ts.verifiedGen = generation
			if e := live.entities[entity]; e != nil && !ts.corruptApproval {
				_, _ = ts.observeLimitsLocked(celsiusSnapshot(e))
			}
		}
		ts.mu.Unlock()
	}
	return unit, nil
}

// ThermostatApproval returns the latest valid effective approval for discovery
// and persistence. It survives disconnects and temporary <2-point degenerate
// intersections.
func (c *Client) ThermostatApproval(deviceID string) (thermostat.Approval, bool) {
	d, err := c.registry.Lookup(deviceID)
	if err != nil {
		return thermostat.Approval{}, false
	}
	entity, _, ok := d.Thermostat()
	if !ok {
		return thermostat.Approval{}, false
	}
	a := c.stream.thermostats[entity].currentApproval()
	return a, a != (thermostat.Approval{})
}

// ExecuteThermostatAction validates, plans, executes and confirms one
// authorized thermostat action within the shared 1.5s HA budget.
func (c *Client) ExecuteThermostatAction(ctx context.Context, authorize Authorize, deviceID string, req thermostat.Request) ActionResult {
	return c.ExecuteThermostatActionWithHooks(ctx, authorize, ActionHooks{}, deviceID, req)
}

// ExecuteThermostatActionWithHooks runs ExecuteThermostatAction with optional
// Broker-side PreWrite and OnHandoff callbacks.
func (c *Client) ExecuteThermostatActionWithHooks(ctx context.Context, authorize Authorize, hooks ActionHooks, deviceID string, req thermostat.Request) (result ActionResult) {
	ctx, cancel := WithBudget(ctx)
	defer cancel()

	// A terminal store failure or revocation also cancels the caller.
	// net/http may report that cancellation before the writer returns.
	defer func() {
		if failure := authorizationFailure(context.Cause(ctx)); failure != nil && errors.Is(result.Err, context.Canceled) {
			result.Err = failure
			result.Code = actionErrorCode(failure)
		}
	}()
	// 1. Static validation before locks or HA calls.
	d, err := c.registry.Lookup(deviceID)
	if err != nil {
		return ActionResult{Outcome: OutcomeNotSent, Code: thermostat.Code(err), Err: err}
	}
	entity, _, ok := d.Thermostat()
	if !ok {
		return ActionResult{Outcome: OutcomeNotSent, Code: "INVALID_ACTION", Err: device.ErrInvalidAction}
	}
	if _, err := d.Resolve(req.Capability, req.Instance); err != nil {
		return ActionResult{Outcome: OutcomeNotSent, Code: thermostat.Code(err), Approval: c.stream.thermostats[entity].currentApproval(), Err: err}
	}
	if err := thermostat.ValidateRequest(req); err != nil {
		return ActionResult{Outcome: OutcomeNotSent, Code: thermostat.Code(err), Approval: c.stream.thermostats[entity].currentApproval(), Err: err}
	}

	ts := c.stream.thermostats[entity]
	if authorize == nil && hooks.AuthorizeStage == nil {
		return ActionResult{Outcome: OutcomeNotSent, Code: actionErrorCode(ErrDenied), Approval: ts.currentApproval(), Err: ErrDenied}
	}
	if err := ctx.Err(); err != nil {
		return ActionResult{Outcome: OutcomeNotSent, Code: "DEVICE_UNREACHABLE", Approval: ts.currentApproval(), Err: err}
	}

	// 2. Per-thermostat serialization bounded by the shared budget.
	select {
	case ts.execLock <- struct{}{}:
	default:
		select {
		case ts.execLock <- struct{}{}:
		case <-ctx.Done():
			return ActionResult{Outcome: OutcomeNotSent, Code: "DEVICE_BUSY", Approval: ts.currentApproval(), Err: ctx.Err()}
		}
	}
	defer func() { <-ts.execLock }()

	// Only the head of each room queue competes for a global slot.
	select {
	case c.actionSlots <- struct{}{}:
		defer func() { <-c.actionSlots }()
	case <-ctx.Done():
		return ActionResult{Outcome: OutcomeNotSent, Code: "DEVICE_BUSY", Approval: ts.currentApproval(), Err: ctx.Err()}
	}
	if err := authorizeStage(ctx, authorize, hooks, StageQueued, ctx.Err); err != nil {
		return ActionResult{Outcome: OutcomeNotSent, Code: actionErrorCode(err), Approval: ts.currentApproval(), Err: err}
	}

	// 3. Plan (with optional targeted pre-read when ambiguous or revoked).
	basis, plan, mode, err := c.planThermostatAction(ctx, authorize, hooks, d, entity, ts, req)
	if err != nil {
		return ActionResult{
			Outcome:  OutcomeNotSent,
			Code:     actionErrorCode(err),
			Approval: ts.currentApproval(),
			Err:      err,
		}
	}
	if plan.NoOp() {
		// Recheck currency, eligibility and approved limits atomically with
		// snapshot publication before returning no-op DONE.
		var appr thermostat.Approval
		err := authorizeStage(ctx, authorize, hooks, StageNoOp, func() error {
			c.stream.dispatch.RLock()
			defer c.stream.dispatch.RUnlock()
			ts.mu.Lock()
			defer ts.mu.Unlock()
			appr = ts.approved
			if !c.Current(basis.Snapshot, entity) || ts.eligibilityRevoked || ts.gridBlocked || ts.corruptApproval ||
				!ts.verifiedLocked(basis) || !plan.TargetAllowed(ts.approved) {
				return thermostat.ErrUnavailable
			}
			if hooks.PreWrite != nil {
				if err := hooks.PreWrite(StageNoOp); err != nil {
					return err
				}
			}
			return ctx.Err()
		})
		if err != nil {
			return ActionResult{Outcome: OutcomeNotSent, Code: actionErrorCode(err), Approval: ts.currentApproval(), Err: err}
		}
		return ActionResult{Outcome: OutcomeDone, Target: plan.Target, Approval: appr}
	}

	// 4. Register active write and submit single POST with pre-dispatch guard.
	c.stream.dispatch.RLock()
	ts.mu.Lock()
	if !c.Current(basis.Snapshot, entity) || ts.eligibilityRevoked || ts.gridBlocked || ts.corruptApproval || !ts.verifiedLocked(basis) || !plan.TargetAllowed(ts.approved) {
		appr := ts.approved
		ts.mu.Unlock()
		c.stream.dispatch.RUnlock()
		return ActionResult{Outcome: OutcomeNotSent, Code: "DEVICE_UNREACHABLE", Approval: appr, Err: thermostat.ErrUnavailable}
	}
	w := ts.beginWriteLocked(basis.generation, plan, mode)
	ts.mu.Unlock()
	c.stream.dispatch.RUnlock()

	preWire := func() error {
		ts.mu.Lock()
		defer ts.mu.Unlock()
		if ts.corruptApproval {
			return thermostat.ErrApproval
		}
		if !ts.verifiedLocked(basis) || ts.gridBlocked {
			return thermostat.ErrMetadata
		}
		if ts.eligibilityRevoked || !plan.TargetAllowed(ts.approved) {
			return thermostat.ErrUnconfirmed
		}
		return nil
	}

	postRes, postErr := c.setTemperatureWithHooks(ctx, deviceID, plan, basis.Snapshot, authorize, preWire, hooks)
	if postErr != nil {
		outcome := OutcomeUncertain
		switch {
		case !postRes.handedOff:
			outcome = OutcomeNotSent
		case postRes.rejected:
			outcome = OutcomeRejected
		}
		res := c.finishThermostatWrite(ctx, entity, ts, basis, w, outcome, confirmNone, postErr)
		res.HandedOff = postRes.handedOff
		return res
	}

	// 5. Confirm via POST evidence, WS event, or at most one bounded GET.
	outcome, src, confirmErr := c.confirmThermostatWriteWithHooks(ctx, authorize, hooks, entity, ts, basis, plan, mode, postRes.Changed, w)
	res := c.finishThermostatWrite(ctx, entity, ts, basis, w, outcome, src, confirmErr)
	res.HandedOff = true
	return res
}

// Confirmation is provisional until the write is retired. Order the final
// decision, approval and ambiguity transition together with stream publication.
func (c *Client) finishThermostatWrite(ctx context.Context, entity string, ts *thermostatState, basis thermostatBasis, w *activeWrite, outcome ActionOutcome, src confirmSource, err error) ActionResult {
	c.stream.dispatch.RLock()
	defer c.stream.dispatch.RUnlock()
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if outcome == OutcomeDone {
		err = c.validateWriteLocked(entity, ts, basis, w)
		if err == nil {
			err = ctx.Err()
		}
		if err != nil {
			outcome, src = OutcomeUncertain, confirmNone
		}
	}
	ts.finishWriteLocked(w, outcome, src)
	result := ActionResult{Outcome: outcome, Approval: ts.approved, Err: err, Code: actionErrorCode(err)}
	if outcome == OutcomeDone {
		result.Target = w.target
	}
	return result
}

// A unit change invalidates a plan independently of WebSocket updates.
type thermostatBasis struct {
	Snapshot
	unitRev uint64
}

func (ts *thermostatState) verifiedLocked(basis thermostatBasis) bool {
	return ts.verifiedGen == basis.generation && ts.unitRev == basis.unitRev
}

func (c *Client) planThermostatAction(ctx context.Context, authorize Authorize, hooks ActionHooks, d *device.Device, entity string, ts *thermostatState, req thermostat.Request) (thermostatBasis, thermostat.Plan, string, error) {
	c.stream.dispatch.RLock()
	live := c.live()
	ts.mu.Lock()
	if live == nil || live.generation == 0 || live.generation != ts.subGen {
		ts.mu.Unlock()
		c.stream.dispatch.RUnlock()
		return thermostatBasis{}, thermostat.Plan{}, "", thermostat.ErrUnavailable
	}
	if ts.corruptApproval {
		ts.mu.Unlock()
		c.stream.dispatch.RUnlock()
		return thermostatBasis{}, thermostat.Plan{}, "", thermostat.ErrApproval
	}
	if ts.verifiedGen != live.generation {
		ts.mu.Unlock()
		c.stream.dispatch.RUnlock()
		return thermostatBasis{}, thermostat.Plan{}, "", thermostat.ErrMetadata
	}
	basis := thermostatBasis{live.Snapshot, ts.unitRev}
	liveEntity := live.entities[entity]
	needG0 := ts.targetAmbiguous || ts.eligibilityRevoked
	wasRevoked := ts.eligibilityRevoked
	approved := ts.approved
	gridBlocked := ts.gridBlocked
	restAhead := ts.restAhead
	restTarget := ts.restTarget
	ts.mu.Unlock()
	c.stream.dispatch.RUnlock()

	if !needG0 {
		if liveEntity == nil {
			return thermostatBasis{}, thermostat.Plan{}, "", thermostat.ErrUnavailable
		}
		view := celsiusSnapshot(liveEntity)
		view.Confirmed = true
		if restAhead {
			attrs := make(map[string]json.RawMessage, len(liveEntity.Attributes)+1)
			maps.Copy(attrs, liveEntity.Attributes)
			attrs["temperature"] = []byte(restTarget)
			view.Attributes = attrs
		}
		plan, err := thermostat.Prepare(d, approved, view, req)
		if err != nil {
			return thermostatBasis{}, thermostat.Plan{}, "", err
		}
		if gridBlocked {
			return thermostatBasis{}, thermostat.Plan{}, "", thermostat.ErrMetadata
		}
		return basis, plan, liveEntity.State, nil
	}

	// Targeted preliminary GET before planning.
	if err := ctx.Err(); err != nil {
		return thermostatBasis{}, thermostat.Plan{}, "", err
	}
	readEntity, err := c.readState(ctx, entity, &actionGuard{
		client:     c,
		authorize:  authorize,
		hooks:      hooks,
		dialStage:  StageG0Dial,
		writeStage: StageG0Write,
	})

	// Validate the read and update eligibility as one operation relative to
	// incoming stream events and unit changes.
	c.stream.dispatch.RLock()
	defer c.stream.dispatch.RUnlock()
	ts.mu.Lock()
	defer ts.mu.Unlock()
	liveAfter := c.live()
	if liveAfter == nil || liveAfter.generation != basis.generation || !ts.verifiedLocked(basis) {
		// Subscription closed or replaced while pre-read was in flight.
		return thermostatBasis{}, thermostat.Plan{}, "", thermostat.ErrUnavailable
	}

	if err != nil {
		if errors.Is(err, ErrMissing) {
			ts.eligibilityRevoked = true
		}
		return thermostatBasis{}, thermostat.Plan{}, "", err
	}

	// Retain valid Celsius bounds from pre-read first, even if stale or incompatible.
	curLiveEntity := liveAfter.entities[entity]
	boundsView := mergePartialREST(curLiveEntity, &readEntity)
	blocked, _ := ts.observeLimitsLocked(boundsView)

	// Reject stale pre-read if any control field changed on WS while it was in flight.
	if !c.Current(basis.Snapshot, entity) {
		if blocked {
			return thermostatBasis{}, thermostat.Plan{}, "", thermostat.ErrMetadata
		}
		return thermostatBasis{}, thermostat.Plan{}, "", thermostat.ErrUnavailable
	}

	// Revoked eligibility requires a strictly full valid pre-read (no inheriting live metadata).
	planView := boundsView
	if wasRevoked {
		planView = strictFullSnapshot(&readEntity)
	}

	plan, prepErr := thermostat.Prepare(d, ts.approved, planView, req)
	if blocked && (prepErr == nil || errors.Is(prepErr, thermostat.ErrUnconfirmed)) {
		prepErr = thermostat.ErrMetadata
	}

	if prepErr != nil {
		if !errors.Is(prepErr, thermostat.ErrUnconfirmed) {
			ts.eligibilityRevoked = true
		}
		return thermostatBasis{}, thermostat.Plan{}, "", prepErr
	}

	// Mode must match live WS mode if not recovering from revoked eligibility.
	if !wasRevoked && curLiveEntity != nil && (curLiveEntity.State == "heat" || curLiveEntity.State == "cool") && readEntity.State != curLiveEntity.State {
		ts.eligibilityRevoked = true
		return thermostatBasis{}, thermostat.Plan{}, "", thermostat.ErrMode
	}

	// Keep any narrower limits even when cancellation prevents dispatch.
	if err := ctx.Err(); err != nil {
		return thermostatBasis{}, thermostat.Plan{}, "", err
	}
	// If eligibility was revoked, only the strict plan above can reach here.
	ts.eligibilityRevoked = false

	return basis, plan, readEntity.State, nil
}

// inspectRestEvidence applies bounds from a POST change or confirming GET and
// verifies that no eligibility, mode, or grid contradiction occurred. It also
// reports whether the REST entity confirms plan.Target and whether the live
// stream still allows REST confirmation without a concurrent WS conflict.
func (c *Client) inspectRestEvidence(entity string, ts *thermostatState, basis thermostatBasis, restEntity *haentity.Entity, plan thermostat.Plan, expectedMode string, w *activeWrite) (restMatched, wsMatchedNow bool, err error) {
	c.stream.dispatch.RLock()
	defer c.stream.dispatch.RUnlock()
	ts.mu.Lock()
	defer ts.mu.Unlock()
	live := c.live()
	if live == nil || live.generation != basis.generation || !ts.verifiedLocked(basis) {
		return false, false, thermostat.ErrUnavailable
	}
	liveEntity := live.entities[entity]
	merged := mergePartialREST(liveEntity, restEntity)
	blocked, supportErr := ts.observeLimitsLocked(merged)

	if restEntity.State == "off" {
		ts.eligibilityRevoked = true
		return false, false, thermostat.ErrOff
	}
	if restEntity.State != expectedMode {
		ts.eligibilityRevoked = true
		if restEntity.State == "" || restEntity.State == "unavailable" || restEntity.State == "unknown" {
			return false, false, thermostat.ErrUnavailable
		}
		return false, false, thermostat.ErrMode
	}
	if supportErr != nil {
		ts.eligibilityRevoked = true
		return false, false, supportErr
	}
	if blocked {
		ts.eligibilityRevoked = true
		return false, false, thermostat.ErrMetadata
	}
	if !plan.TargetAllowed(ts.approved) {
		// Ordinary valid narrowing that excludes this target blocks DONE
		// without permanently revoking eligibility for narrower future targets.
		return false, false, thermostat.ErrUnconfirmed
	}
	if liveEntity == nil || w.wsRevoked || ts.eligibilityRevoked || ts.gridBlocked || w.wsStatus == wsConflicted {
		return false, false, thermostat.ErrUnconfirmed
	}
	return merged.ReportsTarget(plan.Target), w.wsStatus == wsMatched && w.allowWS, nil
}

// Caller holds dispatch and ts.mu. A matching report can advance the control
// revision, so validate the active write against the current subscription.
func (c *Client) validateWriteLocked(entity string, ts *thermostatState, basis thermostatBasis, w *activeWrite) error {
	live := c.live()
	if live == nil || live.generation != basis.generation || !ts.verifiedLocked(basis) || live.entities[entity] == nil {
		return thermostat.ErrUnavailable
	}
	if ts.inFlight != w || w.wsRevoked || w.wsStatus == wsConflicted || ts.eligibilityRevoked ||
		ts.corruptApproval || ts.gridBlocked || !w.plan.TargetAllowed(ts.approved) {
		return thermostat.ErrUnconfirmed
	}
	return nil
}

func (c *Client) confirmThermostatWrite(ctx context.Context, authorize Authorize, entity string, ts *thermostatState, basis thermostatBasis, plan thermostat.Plan, expectedMode string, changed *haentity.Entity, w *activeWrite) (ActionOutcome, confirmSource, error) {
	return c.confirmThermostatWriteWithHooks(ctx, authorize, ActionHooks{}, entity, ts, basis, plan, expectedMode, changed, w)
}

func (c *Client) confirmThermostatWriteWithHooks(ctx context.Context, authorize Authorize, hooks ActionHooks, entity string, ts *thermostatState, basis thermostatBasis, plan thermostat.Plan, expectedMode string, changed *haentity.Entity, w *activeWrite) (ActionOutcome, confirmSource, error) {
	checkLive := func() (ws wsReport, err error) {
		c.stream.dispatch.RLock()
		defer c.stream.dispatch.RUnlock()
		ts.mu.Lock()
		defer ts.mu.Unlock()
		return w.wsStatus, c.validateWriteLocked(entity, ts, basis, w)
	}

	if changed != nil {
		// Record bounds/contradictions and evaluate confirmation atomically under lock.
		restMatched, wsMatchedNow, evErr := c.inspectRestEvidence(entity, ts, basis, changed, plan, expectedMode, w)
		if evErr != nil {
			return OutcomeUncertain, confirmNone, evErr
		}
		if wsMatchedNow {
			return OutcomeDone, confirmStream, nil
		}
		if restMatched {
			return OutcomeDone, confirmREST, nil
		}
	} else {
		ws, err := checkLive()
		if err != nil {
			return OutcomeUncertain, confirmNone, err
		}
		if ws == wsMatched && w.allowWS {
			return OutcomeDone, confirmStream, nil
		}
	}

	// Need one confirming GET within the remaining shared budget.
	if err := ctx.Err(); err != nil {
		return OutcomeUncertain, confirmNone, err
	}
	readCtx, cancelRead := context.WithCancel(ctx)
	defer cancelRead()

	type readResult struct {
		entity haentity.Entity
		err    error
	}
	readDone := make(chan readResult, 1)
	go func() {
		e, rerr := c.readState(readCtx, entity, &actionGuard{
			client:     c,
			authorize:  authorize,
			hooks:      hooks,
			dialStage:  StageGDial,
			writeStage: StageGWrite,
		})
		readDone <- readResult{entity: e, err: rerr}
	}()

	inspectUnwoundRead := func(r readResult) error {
		switch {
		case r.err == nil:
			_, _, evErr := c.inspectRestEvidence(entity, ts, basis, &r.entity, plan, expectedMode, w)
			return evErr
		case errors.Is(r.err, ErrMissing):
			c.stream.dispatch.RLock()
			ts.mu.Lock()
			if ts.verifiedLocked(basis) {
				ts.eligibilityRevoked = true
			}
			ts.mu.Unlock()
			c.stream.dispatch.RUnlock()
			return r.err
		default:
			return nil
		}
	}

	var gotRead *readResult
	for gotRead == nil {
		select {
		case <-w.notify:
			ws, err := checkLive()
			if err != nil {
				cancelRead()
				_ = inspectUnwoundRead(<-readDone)
				return OutcomeUncertain, confirmNone, err
			}
			if ws == wsMatched && w.allowWS {
				// Cancel stalled GET and join it so any already-received contradiction applies.
				cancelRead()
				if evErr := inspectUnwoundRead(<-readDone); evErr != nil {
					return OutcomeUncertain, confirmNone, evErr
				}
				// Recheck live stream after joining GET in case a conflict arrived during unwind.
				wsAfter, errAfter := checkLive()
				if errAfter != nil || wsAfter != wsMatched {
					if errAfter == nil {
						errAfter = thermostat.ErrUnconfirmed
					}
					return OutcomeUncertain, confirmNone, errAfter
				}
				return OutcomeDone, confirmStream, nil
			}
		case r := <-readDone:
			gotRead = &r
		case <-ctx.Done():
			cancelRead()
			_ = inspectUnwoundRead(<-readDone)
			return OutcomeUncertain, confirmNone, ctx.Err()
		}
	}

	// The GET can complete as the caller cancels, and select picks either
	// ready case. Match the ctx.Done branch: keep the evidence, report ctx.
	if err := ctx.Err(); err != nil {
		_ = inspectUnwoundRead(*gotRead)
		return OutcomeUncertain, confirmNone, err
	}

	// Confirming GET completed.
	if gotRead.err != nil {
		if errors.Is(gotRead.err, ErrMissing) {
			c.stream.dispatch.RLock()
			ts.mu.Lock()
			if ts.verifiedLocked(basis) {
				ts.eligibilityRevoked = true
			}
			ts.mu.Unlock()
			c.stream.dispatch.RUnlock()
		}
		return OutcomeUncertain, confirmNone, gotRead.err
	}
	restMatched, wsMatchedNow, evErr := c.inspectRestEvidence(entity, ts, basis, &gotRead.entity, plan, expectedMode, w)
	if evErr != nil {
		return OutcomeUncertain, confirmNone, evErr
	}
	if wsMatchedNow {
		return OutcomeDone, confirmStream, nil
	}
	if restMatched {
		return OutcomeDone, confirmREST, nil
	}

	// Confirming GET returned a valid differing target without forbidding the write.
	// Wait for a qualifying WS event until the original deadline (no 2nd GET, no retry).
	if _, hasNumeric := mergePartialREST(nil, &gotRead.entity).CanonicalTarget(); !hasNumeric {
		// GET omitted or returned non-numeric temperature -> unconfirmed.
		return OutcomeUncertain, confirmNone, thermostat.ErrUnconfirmed
	}
	for {
		select {
		case <-w.notify:
			ws, err := checkLive()
			if err != nil {
				return OutcomeUncertain, confirmNone, err
			}
			if ws == wsMatched && w.allowWS {
				return OutcomeDone, confirmStream, nil
			}
		case <-ctx.Done():
			return OutcomeUncertain, confirmNone, ctx.Err()
		}
	}
}

func actionErrorCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded),
		errors.Is(err, ErrTransport), errors.Is(err, ErrMissing):
		return "DEVICE_UNREACHABLE"
	default:
		return thermostat.Code(err)
	}
}
