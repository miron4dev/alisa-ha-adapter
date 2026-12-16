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
	if !live.Current || live.Confirmed || err != nil && err != thermostat.ErrUnconfirmed {
		return plan, err
	}

	// Keep any newly narrowed approval even if reconciliation fails.
	rejected := thermostat.Plan{Approval: plan.Approval}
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
		return rejected, err
	}
	observed := restObservation(live, &e)
	if observed.State != live.State {
		rejected.Approval = c.approvals[entity].retainHardware(plan.Approval, observed)
		return rejected, thermostat.ErrMode
	}
	// The target itself must come from this read, never from the fallback
	// metadata. Prepare validates its numeric value and the merged grid.
	observed.Attributes["temperature"] = e.Attributes["temperature"]
	observed.Confirmed = true
	plan, err = thermostat.Prepare(d, plan.Approval, observed, request)
	// Target freshness and a tighter safety range are independent. Retain
	// valid restrictions even if the target is missing or superseded.
	retained, saveErr := c.approvals[entity].retain(plan.Approval)
	rejected.Approval = retained
	if saveErr != nil {
		return rejected, saveErr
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
