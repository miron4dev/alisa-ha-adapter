package homeassistant

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"

	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

// ServiceResult carries only the requested entity's reported change.
// Changed is nil when HA accepted the call without reporting this entity.
// The caller must confirm the target separately and never treat this result
// as an update to the live snapshot.
type ServiceResult struct {
	Changed *climate.Entity
}

// SetTemperature submits one planned write. Pass the snapshot used to plan
// it so a disconnect or a newer entity observation invalidates the plan
// before dispatch. It never retries or reads back.
func (c *Client) SetTemperature(ctx context.Context, deviceID string, plan thermostat.Plan, basis Snapshot) (ServiceResult, error) {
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
	var changes []state
	if !c.Current(basis, write.EntityID) {
		return ServiceResult{}, thermostat.ErrUnavailable
	}
	if err := c.request(ctx, http.MethodPost, "/api/services/climate/set_temperature", bytes.NewReader(body), &changes); err != nil {
		return ServiceResult{}, err
	}
	if changes == nil {
		return ServiceResult{}, ErrResponse
	}
	var result ServiceResult
	for _, s := range changes {
		if !s.valid() {
			return ServiceResult{}, ErrResponse
		}
		if s.EntityID == write.EntityID {
			if result.Changed != nil {
				return ServiceResult{}, ErrResponse
			}
			e := s.entity()
			result.Changed = &e
		}
	}
	return result, nil
}
