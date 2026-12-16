package homeassistant

import (
	"sync"

	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

// One slot per writable binding. Restrictions outlive stream generations.
// Updates are ordered against the first HTTP write for this thermostat only.
type approvalSlot struct {
	sync.Mutex
	value thermostat.Approval
}

func (s *approvalSlot) current() thermostat.Approval {
	s.Lock()
	defer s.Unlock()
	return s.value
}

func (s *approvalSlot) retain(a thermostat.Approval) (thermostat.Approval, error) {
	s.Lock()
	defer s.Unlock()
	narrowed, err := s.value.Restrict(a)
	if err == nil {
		s.value = narrowed
	}
	return s.value, err
}

// A mode mismatch already blocks the action. Keep the prior approval if
// the hardware data is invalid, and retain any valid restriction.
func (s *approvalSlot) retainHardware(prior thermostat.Approval, view thermostat.Snapshot) thermostat.Approval {
	narrowed, _ := prior.RestrictHardware(view)
	retained, _ := s.retain(narrowed)
	return retained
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
	a := c.approvals[entity].current()
	return a, a != (thermostat.Approval{})
}

// Even an incompatible setpoint can reveal a valid narrower range.
func (c *Client) checkTarget(entity string, plan thermostat.Plan, view thermostat.Snapshot) error {
	slot := c.approvals[entity]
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
