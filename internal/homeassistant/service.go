package homeassistant

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"

	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

// ServiceResult carries only the requested entity's reported change.
// Changed is nil when HA accepted the call without reporting this entity.
// The caller must confirm the target separately and never treat this result
// as an update to the live snapshot.
type ServiceResult struct {
	Changed   *climate.Entity
	handedOff bool
	rejected  bool
}

// setTemperature submits one planned write. Pass the snapshot used to plan
// it so a disconnect or a newer control-field observation invalidates the
// plan before dispatch, and preWire to recheck thermostat state immediately
// prior to network handoff without holding locks across socket I/O.
// It never retries or reads back. Only ExecuteThermostatAction calls it.
func (c *Client) setTemperature(ctx context.Context, deviceID string, plan thermostat.Plan, basis Snapshot, preWire func() error) (ServiceResult, error) {
	d, err := c.registry.Lookup(deviceID)
	if err != nil {
		return ServiceResult{}, ErrDenied
	}
	write, ok := plan.WriteFor(d)
	if !ok {
		return ServiceResult{}, ErrDenied
	}
	body, err := json.Marshal(write)
	if err != nil {
		return ServiceResult{}, ErrDenied
	}

	// Verify snapshot currency and thermostat eligibility under dispatch.RLock(),
	// then release the lock before network I/O so slow writes never block
	// WebSocket snapshot publication or heartbeat Pong reads.
	c.stream.dispatch.RLock()
	if err := ctx.Err(); err != nil {
		c.stream.dispatch.RUnlock()
		return ServiceResult{}, err
	}
	if c.isRejected() {
		c.stream.dispatch.RUnlock()
		return ServiceResult{}, ErrUnauthorized
	}
	if !c.Current(basis, write.EntityID) {
		c.stream.dispatch.RUnlock()
		return ServiceResult{}, thermostat.ErrUnavailable
	}
	if preWire != nil {
		if err := preWire(); err != nil {
			c.stream.dispatch.RUnlock()
			return ServiceResult{}, err
		}
	}
	c.stream.dispatch.RUnlock()

	var changes []state
	guard := &writeGuard{}
	if err := c.request(ctx, http.MethodPost, "/api/services/climate/set_temperature", bytes.NewReader(body), &changes, guard); err != nil {
		return ServiceResult{handedOff: guard.handedOff.Load(), rejected: guard.rejected}, err
	}
	if changes == nil {
		return ServiceResult{handedOff: true}, ErrResponse
	}
	var result ServiceResult
	result.handedOff = true
	for _, s := range changes {
		if !s.valid() {
			return ServiceResult{handedOff: true}, ErrResponse
		}
		if s.EntityID == write.EntityID {
			if result.Changed != nil {
				return ServiceResult{handedOff: true}, ErrResponse
			}
			e := s.entity()
			result.Changed = &e
		}
	}
	return result, nil
}

type writeGuard struct {
	handedOff atomic.Bool
	rejected  bool
}
