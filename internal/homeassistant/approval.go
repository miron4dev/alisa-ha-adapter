package homeassistant

import (
	"sync"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

// One slot per writable binding. Restrictions outlive stream generations.
// Updates are ordered against the first HTTP write for this thermostat only.
type approvalSlot struct {
	sync.Mutex
	limits   device.Limits
	value    thermostat.Approval
	verified int64 // latest subscription with a verified Celsius installation unit
}

func (s *approvalSlot) current() thermostat.Approval {
	s.Lock()
	defer s.Unlock()
	return s.value
}

func (s *approvalSlot) retain(a thermostat.Approval) (thermostat.Approval, error) {
	s.Lock()
	defer s.Unlock()
	return s.restrict(a)
}

// restrict narrows the approval. The caller holds the lock.
func (s *approvalSlot) restrict(a thermostat.Approval) (thermostat.Approval, error) {
	narrowed, err := s.value.Restrict(a)
	if err == nil {
		s.value = narrowed
	}
	return s.value, err
}

// keep returns a corrupt approval unchanged so the caller keeps persisting
// it and writes stay blocked. Only a valid or absent approval can start
// tracking a verified subscription.
func (s *approvalSlot) keep(a thermostat.Approval, generation int64, initial *climate.Entity) (thermostat.Approval, error) {
	valid, err := a.Validate(s.limits)
	if err != nil {
		return a, err
	}
	s.Lock()
	defer s.Unlock()
	if _, err := s.restrict(valid); err != nil {
		return s.value, err
	}
	if generation > s.verified {
		if initial != nil {
			s.observe(initial)
		}
		s.verified = generation
	}
	return s.value, nil
}

// Start with the latest observation on the verified subscription. Publication
// takes the same locks in the same order, so no change can fall between
// reading the current limits and tracking the next event.
func (c *Client) trackApproval(entity string, last thermostat.Approval, generation int64) {
	c.stream.dispatch.RLock()
	defer c.stream.dispatch.RUnlock()
	live := c.live()
	if live == nil || live.generation != generation {
		return
	}
	// Prepare reports invalid approvals in the normal request error order.
	c.stream.approvals[entity].keep(last, generation, live.entities[entity])
}

func celsiusView(e *climate.Entity) thermostat.Snapshot {
	return thermostat.Snapshot{
		Current: true, Unit: device.Temperature.Unit().HA, State: e.State, Attributes: e.Attributes,
	}
}

// Only a fully validated live observation can establish a first approval.
// Once one exists, even hardware in an unsupported mode can narrow it.
// The caller holds the slot lock.
func (s *approvalSlot) observe(e *climate.Entity) {
	view := celsiusView(e)
	if s.value == (thermostat.Approval{}) {
		if a, err := thermostat.Evaluate(s.limits, s.value, view); err == nil {
			s.value = a
		}
		return
	}
	s.value, _ = s.value.RestrictHardware(view)
}

func (s *approvalSlot) observeStream(generation int64, e *climate.Entity) {
	s.Lock()
	defer s.Unlock()
	if generation == s.verified {
		s.observe(e)
	}
}

// A reconnect preserves the limits but needs its own unit verification.
// Invalid hardware leaves the prior approval unchanged. Eligibility and
// target confirmation are checked separately.
func (s *approvalSlot) retainHardware(generation int64, view thermostat.Snapshot) {
	s.Lock()
	defer s.Unlock()
	if s.verified == generation {
		s.value, _ = s.value.RestrictHardware(view)
	}
}

// ThermostatApproval returns the latest effective approval for persistence
// and discovery. Read it under the per-device action guard after execution,
// including on failure. A disconnected stream does not clear an approval.
func (c *Client) ThermostatApproval(deviceID string) (thermostat.Approval, bool) {
	d, err := c.registry.Lookup(deviceID)
	if err != nil {
		return thermostat.Approval{}, false
	}
	entity, _, ok := d.Thermostat()
	if !ok {
		return thermostat.Approval{}, false
	}
	a := c.stream.approvals[entity].current()
	return a, a != (thermostat.Approval{})
}

// Even an incompatible setpoint can reveal a valid narrower range.
func (c *Client) checkTarget(entity string, plan thermostat.Plan, view thermostat.Snapshot) error {
	slot := c.stream.approvals[entity]
	view.Retained = slot.current()
	a, err := plan.CheckTarget(view)
	retained, saveErr := slot.retain(a)
	if err != nil {
		return err
	}
	if saveErr != nil {
		return saveErr
	}
	if retained != a {
		return thermostat.ErrUnconfirmed
	}
	return nil
}
