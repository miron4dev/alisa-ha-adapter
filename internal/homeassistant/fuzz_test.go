package homeassistant

import (
	"encoding/json"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
)

func FuzzApplyCompact(f *testing.F) {
	f.Add([]byte(`{"a":{"climate.heater":{"s":"heat","a":{"temperature":21,"min_temp":16,"max_temp":24,"target_temp_step":0.5}},"sensor.room":{"s":"20.4","a":{"unit_of_measurement":"°C"}}}}`),
		[]byte(`{"c":{"climate.heater":{"+":{"a":{"temperature":22}},"c":{"id":"ctx"},"lc":1,"lu":2}}}`))
	f.Add([]byte(`{"a":{"climate.heater":{"s":"heat","a":{"temperature":21}}}}`),
		[]byte(`{"c":{"climate.heater":{"-":{"a":["temperature"]}}}}`))
	f.Add([]byte(`{"a":{"climate.heater":{"s":"heat"}}}`),
		[]byte(`{"r":["climate.heater"]}`))
	f.Add([]byte(`{}`), []byte(`{}`))

	reg, err := device.Compile([]config.Device{
		{ID: "heat", Type: config.Thermostat, Name: "Heat", Room: "Room", Entity: "climate.heater", Min: "16", Max: "24"},
		{ID: "air", Type: config.ClimateSensor, Name: "Air", Room: "Room", Properties: map[string]config.Reading{
			"temperature": {Primary: config.Selector{Entity: "sensor.room"}},
		}},
	})
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, initial, delta []byte) {
		if len(initial) > 64<<10 || len(delta) > 64<<10 {
			return
		}
		snap, _, err := apply(reg, nil, 1, json.RawMessage(initial))
		if err != nil {
			return
		}
		if snap.size() > maxResponse {
			t.Fatalf("initial snapshot exceeded maxResponse: %d", snap.size())
		}
		next, _, err := apply(reg, snap, 1, json.RawMessage(delta))
		if err != nil {
			return
		}
		if next.size() > maxResponse {
			t.Fatalf("delta snapshot exceeded maxResponse: %d", next.size())
		}
	})
}
