package homeassistant

import (
	"context"
	"encoding/json"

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

// Compact patches share unchanged immutable attribute bytes. A new report
// of the target (even the same number) gets distinct storage. A patch to
// current_temperature alone must not clear an uncertain write.
func (s Snapshot) targetID(entity string) *byte {
	if e := s.entities[entity]; e != nil {
		if raw := e.Attributes["temperature"]; len(raw) != 0 {
			return &raw[0]
		}
	}
	return nil
}

type targetResult struct {
	basis  *byte
	target json.Number // empty while uncertain
}

// Thermostat returns the planning view for this observation. Supply the
// installation unit verified for the live connection. REST confirmations
// bridge stream lag for subsequent plans without publishing synthetic events.
func (c *Client) Thermostat(basis Snapshot, entity, unit string) thermostat.Snapshot {
	e, ok := basis.Entity(entity)
	if !ok || !c.Current(basis, entity) {
		return thermostat.Snapshot{}
	}
	s := thermostat.Snapshot{Current: true, Confirmed: true, Unit: unit, State: e.State, Attributes: e.Attributes}
	if prior, ok := c.stream.targets.Load(entity); ok {
		result := prior.(targetResult)
		if result.basis == basis.targetID(entity) {
			s.Confirmed = result.target != ""
			if s.Confirmed {
				s.Attributes["temperature"] = []byte(result.target)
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
	if plan.NoOp() {
		if !c.Current(basis, entity) {
			return Rejected, thermostat.ErrUnavailable
		}
		return AlreadySatisfied, nil
	}

	result, err := c.SetTemperature(ctx, deviceID, plan, basis)
	if err != nil && !result.uncertain {
		return Rejected, err
	}
	outcome := Uncertain
	if err == nil {
		outcome, err = c.confirm(ctx, basis, entity, plan.Target, result.Changed)
	}
	// Tying the result to the original observation makes a newer target
	// win even if it arrived between the last check and this store.
	record := targetResult{basis: basis.targetID(entity)}
	if err == nil {
		record.target = plan.Target
	}
	c.stream.targets.Store(entity, record)
	return outcome, err
}

func reports(e *climate.Entity, target json.Number) bool {
	return e != nil && (thermostat.Snapshot{State: e.State, Attributes: e.Attributes}).ReportsTarget(target)
}

// Prefer a newer target observation over either REST response. A matching
// stream event can finish the action even if the single GET is stalled.
func (c *Client) confirm(ctx context.Context, basis Snapshot, entity string, target json.Number, changed *climate.Entity) (Confirmation, error) {
	var (
		done    chan struct{}
		read    climate.Entity
		readErr error
	)
	for {
		if err := ctx.Err(); err != nil {
			return Uncertain, err
		}
		live := c.live()
		if live == nil || live.generation != basis.generation || live.entities[entity] == nil {
			return Uncertain, thermostat.ErrUnavailable
		}
		current := live.entities[entity]
		if live.targetID(entity) != basis.targetID(entity) {
			if reports(current, target) {
				return StreamChange, nil
			}
			return Uncertain, thermostat.ErrUnconfirmed
		}
		if current.State != basis.entities[entity].State {
			return Uncertain, thermostat.ErrUnavailable
		}
		if reports(changed, target) {
			return ServiceChange, nil
		}
		if done == nil {
			readCtx, cancel := context.WithCancel(ctx)
			done = make(chan struct{})
			defer func() {
				cancel()
				<-done
			}()
			go func() {
				defer close(done)
				read, readErr = c.Read(readCtx, entity)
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
			if !reports(&read, target) {
				return Uncertain, thermostat.ErrUnconfirmed
			}
			return Readback, nil
		}
	}
}
