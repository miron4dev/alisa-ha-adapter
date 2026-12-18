package homeassistant

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"maps"

	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

type fields = map[string]json.RawMessage

// entityEvent describes the semantic effect of one compact WebSocket update
// on a single entity.
type entityEvent struct {
	controlChanged        bool // state or an attribute planning reads changed/removed, or entity added/removed
	targetReported        bool // entity added/removed, or attributes.temperature explicitly updated/removed
	controlFieldsReported bool // mode, target, limits and support supplied together
	stepReported          bool // only optional when a device-verified step is configured
}

// HA uses the same compact fields in an addition and in the "+" part
// of a change. Only additions replace the entire attribute map.
func compact(data json.RawMessage, previous *climate.Entity) (*climate.Entity, entityEvent, error) {
	var plus fields
	var removed []string
	if previous == nil {
		if jsonv2.Unmarshal(data, &plus) != nil || plus["s"] == nil {
			return nil, entityEvent{}, ErrResponse
		}
	} else {
		var patch fields
		if jsonv2.Unmarshal(data, &patch) != nil || len(patch) == 0 {
			return nil, entityEvent{}, ErrResponse
		}
		for sign, value := range patch {
			switch sign {
			case "+":
				if jsonv2.Unmarshal(value, &plus) != nil || plus == nil {
					return nil, entityEvent{}, ErrResponse
				}
			case "-":
				var minus struct {
					Attributes []string `json:"a"`
				}
				if jsonv2.Unmarshal(value, &minus, jsonv2.RejectUnknownMembers(true)) != nil || len(minus.Attributes) == 0 {
					return nil, entityEvent{}, ErrResponse
				}
				removed = minus.Attributes
			default:
				return nil, entityEvent{}, ErrResponse
			}
		}
		if len(plus) == 0 && len(removed) == 0 {
			return nil, entityEvent{}, ErrResponse
		}
	}

	next := &climate.Entity{Attributes: make(fields)}
	if previous != nil {
		next.State = previous.State
		maps.Copy(next.Attributes, previous.Attributes)
	}
	var attrs fields
	stateUpdated := false
	for name, value := range plus {
		switch name {
		case "s":
			if len(value) == 0 || value[0] != '"' || jsonv2.Unmarshal(value, &next.State) != nil {
				return nil, entityEvent{}, ErrResponse
			}
			stateUpdated = true
		case "a":
			if jsonv2.Unmarshal(value, &attrs) != nil || attrs == nil {
				return nil, entityEvent{}, ErrResponse
			}
			maps.Copy(next.Attributes, attrs)
		default:
			// Ignore HA metadata keys (e.g. c, lc, lu, lr and future fields)
			// that are not inputs to any mapping so HA upgrades never break
			// the live subscription.
		}
	}

	// Only attributes that planning reads advance the control revision, so
	// room readings, hvac_action or a renamed entity leave a plan current (ADR-0002).
	ev := entityEvent{
		controlChanged: previous == nil || stateUpdated,
		targetReported: previous == nil || attrs["temperature"] != nil,
		controlFieldsReported: stateUpdated && attrs["temperature"] != nil &&
			attrs["min_temp"] != nil && attrs["max_temp"] != nil &&
			attrs["supported_features"] != nil && attrs["hvac_modes"] != nil,
		stepReported: attrs["target_temp_step"] != nil,
	}
	for _, name := range removed {
		if name == "" || attrs[name] != nil {
			return nil, entityEvent{}, ErrResponse
		}
		if _, present := next.Attributes[name]; !present {
			continue
		}
		delete(next.Attributes, name)
		ev.controlChanged = ev.controlChanged || thermostat.ControlAttribute(name)
		ev.targetReported = ev.targetReported || name == "temperature"
	}
	for name := range attrs {
		if thermostat.ControlAttribute(name) {
			ev.controlChanged = true
			break
		}
	}
	return next, ev, nil
}
