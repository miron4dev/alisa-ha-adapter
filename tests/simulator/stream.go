package simulator

import (
	"encoding/json"
	"fmt"
	"net/http"
)

// ThermostatSnapshot is an initial subscribe_entities event for one
// synthetic thermostat. It also works with the Compose runner's program.
func ThermostatSnapshot(entity string, target int) Frame {
	return Frame{Event: json.RawMessage(fmt.Sprintf(`{"a":{%q:{"s":"heat","a":{"temperature":%d,"min_temp":5,"max_temp":25,"target_temp_step":0.5,"supported_features":1,"hvac_modes":["heat"]}}}}`, entity, target))}
}

// EntityChanges exercises B19 with one configured thermostat. The unrelated
// entity must not trigger an update. Each subsequent change must be visible
// as one complete event, including deletion and reappearance.
func EntityChanges(entity string) []Frame {
	return []Frame{
		ThermostatSnapshot(entity, 21),
		{Event: json.RawMessage(`{"a":{"light.unrelated":{"s":"on","a":{}}}}`)},
		{Event: json.RawMessage(fmt.Sprintf(`{"c":{%q:{"+":{"a":{"temperature":22,"current_temperature":19.75}}}}}`, entity))},
		{Event: json.RawMessage(fmt.Sprintf(`{"c":{%q:{"+":{"s":"off"},"-":{"a":["current_temperature"]}}}}`, entity))},
		{Event: json.RawMessage(fmt.Sprintf(`{"r":[%q]}`, entity))},
		ThermostatSnapshot(entity, 20),
	}
}

// Recovery scripts B20 across an interrupted update, an unavailable HA
// origin and a replacement snapshot with a changed target.
func Recovery(entity string) []Session {
	return []Session{
		{Frames: []Frame{
			ThermostatSnapshot(entity, 21),
			{Event: json.RawMessage(fmt.Sprintf(`{"c":{%q:{"+":{"a":{"temperature":23}}}}}`, entity)), Interrupt: true},
		}},
		{Status: http.StatusServiceUnavailable},
		{Frames: []Frame{ThermostatSnapshot(entity, 19)}},
	}
}
