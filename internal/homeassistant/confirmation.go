package homeassistant

import (
	"context"
	"encoding/json"
	"maps"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

// Confirmation identifies the evidence for an action. Only a nil error
// means success. An uncertain write must never be resubmitted automatically.
type Confirmation uint8

const (
	Rejected Confirmation = iota
	Uncertain
	AlreadySatisfied
	ServiceChange
	StreamChange
	Readback
)

// Thermostat returns the planning view for this observation. Supply the
// installation unit verified for the live connection. REST confirmations
// bridge stream lag for subsequent plans without publishing synthetic events.
func (c *Client) Thermostat(basis Snapshot, entity, unit string) thermostat.Snapshot {
	e, ok := basis.Entity(entity)
	var retained thermostat.Approval
	if slot := c.stream.approvals[entity]; slot != nil {
		retained = slot.current()
	}
	t := &c.stream.targets
	t.Lock()
	defer t.Unlock()
	if !ok || !c.Current(basis, entity) {
		return thermostat.Snapshot{Retained: retained}
	}
	s := thermostat.Snapshot{Current: true, Confirmed: true, Retained: retained, Unit: unit, State: e.State, Attributes: e.Attributes}
	if h := t.byEntity[entity]; h != nil {
		if h.active != nil {
			s.Confirmed = false
		} else if w := h.latest; w != nil {
			s.Confirmed = w.confirmed && !w.needsRead && w.report == noReport
			if s.Confirmed {
				s.Attributes["temperature"] = []byte(w.target)
			}
		}
	}
	return s
}

// ExecuteTemperature runs an approved plan under the batch's WithBudget
// context. The caller serializes planning and execution per thermostat and
// owns authorization and deduplication. Never use a raw POST as confirmation.
func (c *Client) ExecuteTemperature(ctx context.Context, deviceID string, plan thermostat.Plan, basis Snapshot) (Confirmation, error) {
	ctx, cancel := WithBudget(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return Rejected, err
	}
	d, err := c.registry.Lookup(deviceID)
	if err != nil {
		return Rejected, ErrDenied
	}
	entity, _, ok := d.Thermostat()
	if !ok || plan.Target == "" {
		return Rejected, ErrDenied
	}
	// Prepare only issues plans for verified Celsius installations.
	s := c.Thermostat(basis, entity, device.Temperature.Unit().HA)
	if err := plan.Recheck(d, s); err != nil {
		return Rejected, err
	}
	slot := c.stream.approvals[entity]
	if retained, err := slot.keep(plan.Approval, basis.generation, nil); err != nil || retained != plan.Approval {
		return Rejected, thermostat.ErrUnconfirmed
	}
	if plan.NoOp() {
		if !c.Current(basis, entity) {
			return Rejected, thermostat.ErrUnavailable
		}
		return AlreadySatisfied, nil
	}

	w, ok := c.stream.targets.begin(basis, entity, plan.Target)
	if !ok {
		return Rejected, thermostat.ErrUnavailable
	}
	result, err := c.SetTemperature(ctx, deviceID, plan, basis)
	outcome := Uncertain
	if err == nil {
		if result.Changed != nil {
			err = c.recordEvidence(basis, entity, plan, s, result.Changed, w)
		}
		if err == nil {
			outcome, err = c.confirm(ctx, basis, entity, plan, result.Changed, w)
		}
	} else if !result.uncertain {
		outcome = Rejected
	}
	c.stream.targets.finish(entity, w, outcome)
	return outcome, err
}

func reports(e *climate.Entity, target json.Number) bool {
	return e != nil && (thermostat.Snapshot{State: e.State, Attributes: e.Attributes}).ReportsTarget(target)
}

// HA may omit metadata in a service result or readback. Only fill omissions
// from the live snapshot. An explicit contradiction invalidates the evidence.
func restObservation(live thermostat.Snapshot, e *climate.Entity) thermostat.Snapshot {
	live.State = e.State
	live.Attributes = maps.Clone(live.Attributes)
	maps.Copy(live.Attributes, e.Attributes)
	return live
}

// Record restrictions on receipt, even if a concurrent stream event
// supersedes the target before confirmation examines the response.
func (c *Client) recordEvidence(basis Snapshot, entity string, plan thermostat.Plan, live thermostat.Snapshot, e *climate.Entity, w *targetWrite) error {
	observed := restObservation(live, e)
	c.stream.approvals[entity].retainHardware(basis.generation, observed)
	_, err := plan.CheckTarget(observed)
	if observed.State != live.State {
		err = thermostat.ErrMode
	}
	if err != nil && err != thermostat.ErrUnconfirmed {
		c.stream.targets.requireRead(basis, entity, w)
	}
	return err
}

func (c *Client) checkEvidence(entity string, plan thermostat.Plan, live thermostat.Snapshot, e *climate.Entity) error {
	observed := restObservation(live, e)
	if observed.State != live.State {
		return thermostat.ErrMode
	}
	return c.checkTarget(entity, plan, observed)
}

// Prefer a newer target observation over either REST response. A matching
// stream event can finish the action even if the single GET is stalled.
func (c *Client) confirm(ctx context.Context, basis Snapshot, entity string, plan thermostat.Plan, changed *climate.Entity, w *targetWrite) (Confirmation, error) {
	target := plan.Target
	var (
		done        chan struct{}
		stopRead    context.CancelFunc
		read        climate.Entity
		readErr     error
		evidenceErr error
	)
	for {
		if err := ctx.Err(); err != nil {
			return Uncertain, err
		}
		c.stream.targets.Lock()
		live := c.live()
		report := w.report
		c.stream.targets.Unlock()
		if live == nil || live.generation != basis.generation || live.entities[entity] == nil {
			return Uncertain, thermostat.ErrUnavailable
		}
		current := live.entities[entity]
		view := celsiusView(current)
		// A stream match can cancel a stalled GET. Join the reader first
		// so any completed read's restrictions apply to this check too.
		if report == matchingReport && !w.overlap && done != nil {
			stopRead()
			<-done
			if evidenceErr != nil {
				return Uncertain, evidenceErr
			}
		}
		err := c.checkTarget(entity, plan, view)
		if current.State != basis.entities[entity].State {
			return Uncertain, thermostat.ErrUnavailable
		}
		if err != nil {
			return Uncertain, err
		}
		if changed != nil {
			if err := c.checkEvidence(entity, plan, view, changed); err != nil {
				return Uncertain, err
			}
		}
		if !c.Current(live.Snapshot, entity) || ctx.Err() != nil {
			continue
		}
		switch report {
		case conflictingReport:
			return Uncertain, thermostat.ErrUnconfirmed
		case matchingReport:
			// With overlapping writes this may be an earlier report of
			// the same value. Require independent REST confirmation.
			if !w.overlap {
				return StreamChange, nil
			}
		}
		if reports(changed, target) {
			return ServiceChange, nil
		}
		if done == nil {
			readCtx, cancel := context.WithCancel(ctx)
			stopRead = cancel
			done = make(chan struct{})
			defer func() {
				cancel()
				<-done
			}()
			go func() {
				defer close(done)
				read, readErr = c.Read(readCtx, entity)
				if readErr == nil {
					evidenceErr = c.recordEvidence(basis, entity, plan, view, &read, w)
				}
			}()
		}
		select {
		case <-live.done:
		case <-live.replaced:
		case <-done:
			// Recheck the live target after the read completed.
			if !c.Current(live.Snapshot, entity) || ctx.Err() != nil {
				continue
			}
			if readErr != nil {
				return Uncertain, readErr
			}
			if evidenceErr != nil {
				return Uncertain, evidenceErr
			}
			if err := c.checkEvidence(entity, plan, view, &read); err != nil {
				return Uncertain, err
			}
			if !reports(&read, target) {
				return Uncertain, thermostat.ErrUnconfirmed
			}
			if !c.Current(live.Snapshot, entity) || ctx.Err() != nil {
				continue
			}
			return Readback, nil
		}
	}
}
