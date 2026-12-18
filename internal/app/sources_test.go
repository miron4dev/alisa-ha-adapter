package app

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
)

func TestSourceQuarantine(t *testing.T) {
	reg, err := device.Compile([]config.Device{{ID: "air", Type: config.ClimateSensor, Room: "test", Name: "test", Properties: map[string]config.Reading{
		"temperature": {Primary: config.Selector{Entity: "sensor.primary"}, Fallback: &config.Selector{Entity: "sensor.backup"}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	a := adapter{reg: reg}
	s := &climate.Snapshot{Entities: map[string]climate.Entity{
		"sensor.primary": {State: "20", Attributes: map[string]json.RawMessage{"unit_of_measurement": json.RawMessage(`"°F"`)}},
		"sensor.backup":  {State: "21", Attributes: map[string]json.RawMessage{"unit_of_measurement": json.RawMessage(`"°C"`)}},
	}}
	got := a.sources(s)
	if len(got) != 2 || got[0].Selected || got[0].Fault != "incompatible_unit" || !got[1].Selected || got[1].Fault != "" {
		t.Fatal(got)
	}
	s.Entities["sensor.primary"] = s.Entities["sensor.backup"]
	got = a.sources(s)
	if !got[0].Selected || got[1].Selected || got[0].Fault != "" {
		t.Fatal(got)
	}
	if faultCode(errors.New("secret")) != "ha_unavailable" {
		t.Fatal("untrusted fault")
	}
}
