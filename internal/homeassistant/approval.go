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

// keep retains an approval in its configured form and, for a nonzero
// generation, applies that subscription's later stream restrictions. One
// lock covers both, so a restriction published once the unit is verified
// always finds the approval to narrow. The unit belongs to the installation,
// so the approval does not affect its verification. An unusable approval is
// returned unchanged and never retained: the caller keeps persisting it, and
// writes stay blocked until the operator approves a new range.
func (s *approvalSlot) keep(limits device.Limits, a thermostat.Approval, generation int64) (thermostat.Approval, error) {
	valid, err := a.Validate(limits)
	s.Lock()
	defer s.Unlock()
	s.verified = max(s.verified, generation)
	if err != nil {
		return a, err
	}
	return s.restrict(valid)
}

func celsiusView(e *climate.Entity) thermostat.Snapshot {
	return thermostat.Snapshot{
		Current: true, Unit: device.Temperature.Unit().HA, State: e.State, Attributes: e.Attributes,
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
