package homeassistant

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"maps"
	"slices"

	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
)

type fields = map[string]json.RawMessage

// entityEvent describes the semantic effect of one compact WebSocket update
// on a single entity.
type entityEvent struct {
	controlChanged bool // state or any non-room attribute changed/removed, or entity added/removed
	targetReported bool // entity added/removed, or attributes.temperature explicitly updated/removed
	fullState      bool // full addition ("a") or change ("c") carrying state + all mandatory control metadata
}

func isRoomOnlyAttr(name string) bool {
	return name == "current_temperature" || name == "current_humidity"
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
		case "c", "lc", "lu":
			// HA context and timestamps aren't inputs to any mapping.
		default:
			return nil, entityEvent{}, ErrResponse
		}
	}
	for _, name := range removed {
		if name == "" || attrs[name] != nil || next.Attributes[name] == nil {
			return nil, entityEvent{}, ErrResponse
		}
		delete(next.Attributes, name)
	}

	ev := entityEvent{
		controlChanged: previous == nil || stateUpdated,
		targetReported: previous == nil || attrs["temperature"] != nil || slices.Contains(removed, "temperature"),
		fullState:      previous == nil,
	}
	if !ev.controlChanged {
		for k := range attrs {
			if !isRoomOnlyAttr(k) {
				ev.controlChanged = true
				break
			}
		}
	}
	if !ev.controlChanged {
		for _, k := range removed {
			if !isRoomOnlyAttr(k) {
				ev.controlChanged = true
				break
			}
		}
	}
	if !ev.fullState && stateUpdated &&
		attrs["min_temp"] != nil &&
		attrs["max_temp"] != nil &&
		attrs["supported_features"] != nil &&
		attrs["hvac_modes"] != nil {
		ev.fullState = true
	}
	return next, ev, nil
}
