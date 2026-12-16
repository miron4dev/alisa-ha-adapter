package homeassistant

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"maps"
	"slices"

	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
)

type fields = map[string]json.RawMessage

// HA uses the same compact fields in an addition and in the "+" part
// of a change. Only additions replace the entire attribute map.
func compact(data json.RawMessage, previous *climate.Entity) (*climate.Entity, bool, error) {
	var plus fields
	var removed []string
	if previous == nil {
		if jsonv2.Unmarshal(data, &plus) != nil || plus["s"] == nil {
			return nil, false, ErrResponse
		}
	} else {
		var patch fields
		if jsonv2.Unmarshal(data, &patch) != nil || len(patch) == 0 {
			return nil, false, ErrResponse
		}
		for sign, value := range patch {
			switch sign {
			case "+":
				if jsonv2.Unmarshal(value, &plus) != nil || plus == nil {
					return nil, false, ErrResponse
				}
			case "-":
				var minus struct {
					Attributes []string `json:"a"`
				}
				if jsonv2.Unmarshal(value, &minus, jsonv2.RejectUnknownMembers(true)) != nil || len(minus.Attributes) == 0 {
					return nil, false, ErrResponse
				}
				removed = minus.Attributes
			default:
				return nil, false, ErrResponse
			}
		}
		if len(plus) == 0 && len(removed) == 0 {
			return nil, false, ErrResponse
		}
	}

	next := &climate.Entity{Attributes: make(fields)}
	if previous != nil {
		next.State = previous.State
		maps.Copy(next.Attributes, previous.Attributes)
	}
	var attrs fields
	for name, value := range plus {
		switch name {
		case "s":
			if value[0] != '"' || jsonv2.Unmarshal(value, &next.State) != nil {
				return nil, false, ErrResponse
			}
		case "a":
			if jsonv2.Unmarshal(value, &attrs) != nil || attrs == nil {
				return nil, false, ErrResponse
			}
			maps.Copy(next.Attributes, attrs)
		case "c", "lc", "lu":
			// HA context and timestamps aren't inputs to any mapping.
		default:
			return nil, false, ErrResponse
		}
	}
	for _, name := range removed {
		if name == "" || attrs[name] != nil || next.Attributes[name] == nil {
			return nil, false, ErrResponse
		}
		delete(next.Attributes, name)
	}
	return next, previous == nil || attrs["temperature"] != nil || slices.Contains(removed, "temperature"), nil
}
