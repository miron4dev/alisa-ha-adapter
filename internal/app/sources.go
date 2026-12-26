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
	switch {
	case err == nil:
		return ""
	case errors.Is(err, homeassistant.ErrUnauthorized):
		return "ha_unauthorized"
	case errors.Is(err, homeassistant.ErrForbidden):
		return "ha_forbidden"
	case errors.Is(err, homeassistant.ErrTLS):
		return "ha_tls"
	case errors.Is(err, homeassistant.ErrSubscription):
		return "ha_subscription"
	case errors.Is(err, homeassistant.ErrHeartbeat):
		return "ha_heartbeat"
	case errors.Is(err, homeassistant.ErrRedirect):
		return "ha_redirect"
	case errors.Is(err, homeassistant.ErrResponse), errors.Is(err, homeassistant.ErrTooLarge):
		return "ha_invalid_response"
	case errors.Is(err, homeassistant.ErrMessageTimeout), errors.Is(err, context.DeadlineExceeded):
		return "ha_timeout"
	case errors.Is(err, climate.ErrNoEntity):
		return "missing_entity"
	case errors.Is(err, climate.ErrNoValue):
		return "missing_value"
	case errors.Is(err, climate.ErrUnavailable), errors.Is(err, thermostat.ErrUnavailable):
		return "unavailable"
	case errors.Is(err, climate.ErrUnit):
		return "incompatible_unit"
	case errors.Is(err, climate.ErrDeviceClass):
		return "incompatible_class"
	case errors.Is(err, climate.ErrOutOfRange):
		return "out_of_range"
	case errors.Is(err, climate.ErrNotNumeric), errors.Is(err, thermostat.ErrUnconfirmed):
		return "invalid_value"
	case errors.Is(err, thermostat.ErrMode):
		return "unsupported_mode"
	case errors.Is(err, thermostat.ErrMetadata), errors.Is(err, thermostat.ErrApproval):
		return "incompatible_metadata"
	default:
		return "ha_unavailable"
	}
}

func (a *adapter) sources(s *climate.Snapshot) []source {
	var result []source
	for _, d := range a.reg.Devices() {
		switch d.Type() {
		case device.Thermostat:
			id, limits, _ := d.Thermostat()
			fault := "missing_entity"
			if e, present := s.Entities[id]; present {
				view := thermostat.Snapshot{Current: true, State: e.State, Attributes: e.Attributes, Unit: s.TemperatureUnit}
				// Evaluate runtime availability and approved range first so an
				// unavailable entity with empty attributes reports "unavailable"
				// instead of "incompatible_metadata".
				_, err := thermostat.Evaluate(limits, a.savedApproval(d.ID()), view)
				if err == nil {
					switch e.State {
					case "off":
					case "heat", "cool":
						if _, ok := view.CanonicalTarget(); !ok {
							err = thermostat.ErrUnconfirmed
						}
					default:
						err = thermostat.ErrMode
					}
				}
				fault = faultCode(err)
			}
			result = append(result, source{Device: d.ID(), Property: device.Temperature, Role: "target", Entity: id, Attribute: "temperature", Selected: fault == "", Fault: fault})
		case device.ClimateSensor:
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
	}
	return result
}
