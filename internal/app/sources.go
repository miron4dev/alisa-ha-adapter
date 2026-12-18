package app

import (
	"context"
	"errors"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
)

// Report only local identifiers and fixed fault codes. Never serialize
// upstream state, arbitrary attributes or error text into health or logs.
func faultCode(err error) string {
	switch err {
	case nil:
		return ""
	case homeassistant.ErrUnauthorized:
		return "ha_unauthorized"
	case homeassistant.ErrForbidden:
		return "ha_forbidden"
	case homeassistant.ErrTLS:
		return "ha_tls"
	case homeassistant.ErrSubscription:
		return "ha_subscription"
	case homeassistant.ErrHeartbeat:
		return "ha_heartbeat"
	case homeassistant.ErrRedirect:
		return "ha_redirect"
	case homeassistant.ErrResponse, homeassistant.ErrTooLarge:
		return "ha_invalid_response"
	case homeassistant.ErrMessageTimeout, context.DeadlineExceeded:
		return "ha_timeout"
	case climate.ErrNoEntity:
		return "missing_entity"
	case climate.ErrNoValue:
		return "missing_value"
	case climate.ErrUnavailable, thermostat.ErrUnavailable:
		return "unavailable"
	case climate.ErrUnit:
		return "incompatible_unit"
	case climate.ErrDeviceClass:
		return "incompatible_class"
	case climate.ErrOutOfRange:
		return "out_of_range"
	case climate.ErrNotNumeric, thermostat.ErrUnconfirmed:
		return "invalid_value"
	}
	if errors.Is(err, thermostat.ErrMode) {
		return "unsupported_mode"
	}
	if errors.Is(err, thermostat.ErrMetadata) {
		return "incompatible_metadata"
	}
	return "ha_unavailable"
}

func (a *adapter) sources(s *climate.Snapshot) []source {
	var result []source
	for _, d := range a.reg.Devices() {
		if id, limits, ok := d.Thermostat(); ok {
			fault := "missing_entity"
			if e, present := s.Entities[id]; present {
				view := thermostat.Snapshot{Current: true, State: e.State, Attributes: e.Attributes, Unit: s.TemperatureUnit}
				_, err := thermostat.Preview(limits, view)
				if err == nil {
					_, err = thermostat.Evaluate(limits, a.saved[d.ID()], view)
				}
				fault = faultCode(err)
			}
			result = append(result, source{Device: d.ID(), Property: device.Temperature, Role: "target", Entity: id, Attribute: "temperature", Selected: fault == "", Fault: fault})
			continue
		}
		_, selections := climate.Map(d, s)
		for _, sel := range selections {
			for i, src := range sel.Sources {
				role := "primary"
				if i != 0 {
					role = "fallback"
				}
				result = append(result, source{Device: d.ID(), Property: sel.Property, Role: role, Entity: src.Selector.Entity, Attribute: src.Selector.Attribute, Selected: sel.Winner == i, Fault: faultCode(src.Err)})
			}
		}
	}
	return result
}
