package homeassistant

import (
	"context"
	"encoding/json"

	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

// PrepareTemperature plans an authorized request from a live observation.
// When earlier writes leave the target ambiguous, reconcile with at most
// one targeted GET before planning a delta or acknowledging a no-op. Use
// the same batch WithBudget context and per-device guard for execution.
func (c *Client) PrepareTemperature(ctx context.Context, deviceID string, last thermostat.Approval, basis Snapshot, unit string, request thermostat.Request) (thermostat.Plan, error) {
	d, err := c.registry.Lookup(deviceID)
	if err != nil {
		return thermostat.Plan{}, err
	}
	entity, _, _ := d.Thermostat()
	live := c.Thermostat(basis, entity, unit)
	plan, err := thermostat.Prepare(d, last, live, request)
	if !live.Current || err != nil && err != thermostat.ErrUnconfirmed {
		return plan, err
	}

	// The range and installation unit are valid even if the target is
	// unconfirmed. Track stream restrictions while a read is in flight.
	slot := c.stream.approvals[entity]
	retained, saveErr := slot.retainFor(plan.Approval, basis.generation)
	rejected := thermostat.Plan{Approval: retained}
	if saveErr != nil {
		return rejected, saveErr
	}
	if retained != plan.Approval {
		return rejected, thermostat.ErrUnconfirmed
	}
	if live.Confirmed {
		return plan, err
	}
	t := &c.stream.targets
	t.Lock()
	h := t.byEntity[entity]
	if h == nil || h.active != nil || h.latest == nil || !c.Current(basis, entity) {
		t.Unlock()
		return rejected, thermostat.ErrUnconfirmed
	}
	prior := h.latest
	t.Unlock()

	ctx, cancel := WithBudget(ctx)
	defer cancel()
	e, err := c.Read(ctx, entity)
	if err != nil {
		// The stream may have narrowed the approval during the failed GET.
		rejected.Approval = slot.current()
		return rejected, err
	}
	observed := restObservation(live, &e)
	// The target itself must come from this read, never from the fallback
	// metadata. Prepare validates its numeric value and the merged grid.
	observed.Attributes["temperature"] = e.Attributes["temperature"]
	observed.Confirmed = true
	plan, err = thermostat.Prepare(d, plan.Approval, observed, request)
	// Target freshness and a tighter safety range are independent. Retain
	// valid restrictions even if the target is missing or superseded.
	retained, saveErr = slot.retain(plan.Approval)
	rejected.Approval = retained
	if saveErr != nil {
		return rejected, saveErr
	}
	if observed.State != live.State {
		return rejected, thermostat.ErrMode
	}
	if err != nil {
		return rejected, err
	}
	if retained != plan.Approval {
		return rejected, thermostat.ErrUnconfirmed
	}
	target := json.Number(e.Attributes["temperature"])
	t.Lock()
	defer t.Unlock()
	if err := ctx.Err(); err != nil {
		return rejected, err
	}
	if !c.Current(basis, entity) || h != t.byEntity[entity] || h.latest != prior || h.active != nil {
		return rejected, thermostat.ErrUnavailable
	}
	// The stream value may predate every outstanding write, even if it
	// equals this GET. Only a subsequent explicit report can show progress.
	// If the GET changed the target, a matching report could belong to
	// any earlier overlapping write. Keep that ambiguity across reads.
	changed := !observed.ReportsTarget(prior.target)
	h.latest = &targetWrite{
		target: target, confirmed: true,
		overlap:   prior.overlap || changed,
		mayRepeat: prior.mayRepeat || changed && prior.overlap,
	}
	return plan, nil
}
