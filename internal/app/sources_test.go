package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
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

func TestFaultCodeAllMappings(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, ""},
		{"unauthorized", homeassistant.ErrUnauthorized, "ha_unauthorized"},
		{"forbidden", homeassistant.ErrForbidden, "ha_forbidden"},
		{"tls", homeassistant.ErrTLS, "ha_tls"},
		{"subscription", homeassistant.ErrSubscription, "ha_subscription"},
		{"heartbeat", homeassistant.ErrHeartbeat, "ha_heartbeat"},
		{"redirect", homeassistant.ErrRedirect, "ha_redirect"},
		{"response", homeassistant.ErrResponse, "ha_invalid_response"},
		{"too large", homeassistant.ErrTooLarge, "ha_invalid_response"},
		{"message timeout", homeassistant.ErrMessageTimeout, "ha_timeout"},
		{"deadline exceeded", context.DeadlineExceeded, "ha_timeout"},
		{"missing entity", climate.ErrNoEntity, "missing_entity"},
		{"missing value", climate.ErrNoValue, "missing_value"},
		{"climate unavailable", climate.ErrUnavailable, "unavailable"},
		{"thermostat unavailable", thermostat.ErrUnavailable, "unavailable"},
		{"unit", climate.ErrUnit, "incompatible_unit"},
		{"class", climate.ErrDeviceClass, "incompatible_class"},
		{"out of range", climate.ErrOutOfRange, "out_of_range"},
		{"not numeric", climate.ErrNotNumeric, "invalid_value"},
		{"unconfirmed", thermostat.ErrUnconfirmed, "invalid_value"},
		{"mode wrapped", fmt.Errorf("%w: bad mode", thermostat.ErrMode), "unsupported_mode"},
		{"metadata wrapped", fmt.Errorf("%w: bad bounds", thermostat.ErrMetadata), "incompatible_metadata"},
		{"unknown error", errors.New("raw upstream text"), "ha_unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := faultCode(tc.err); got != tc.want {
				t.Errorf("faultCode(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

func TestSourcesThermostat(t *testing.T) {
	reg, err := device.Compile([]config.Device{{
		ID: "heat", Type: config.Thermostat, Room: "room", Name: "Heat",
		Entity: "climate.test", Min: "16", Max: "24",
	}})
	if err != nil {
		t.Fatal(err)
	}
	a := adapter{reg: reg}
	healthyAttrs := map[string]json.RawMessage{
		"supported_features": json.RawMessage(`1`),
		"hvac_modes":         json.RawMessage(`["heat","off"]`),
		"min_temp":           json.RawMessage(`5`),
		"max_temp":           json.RawMessage(`25`),
		"target_temp_step":   json.RawMessage(`0.5`),
		"temperature":        json.RawMessage(`21`),
	}
	// Missing entity
	got := a.sources(&climate.Snapshot{TemperatureUnit: "°C", Entities: map[string]climate.Entity{}})
	if len(got) != 1 || got[0].Selected || got[0].Fault != "missing_entity" {
		t.Fatalf("missing entity: %+v", got)
	}
	// Healthy thermostat
	got = a.sources(&climate.Snapshot{TemperatureUnit: "°C", Entities: map[string]climate.Entity{
		"climate.test": {State: "heat", Attributes: healthyAttrs},
	}})
	if len(got) != 1 || !got[0].Selected || got[0].Fault != "" {
		t.Fatalf("healthy: %+v", got)
	}
	// Thermostat off is still structurally valid for selection/health
	got = a.sources(&climate.Snapshot{TemperatureUnit: "°C", Entities: map[string]climate.Entity{
		"climate.test": {State: "off", Attributes: healthyAttrs},
	}})
	if len(got) != 1 || !got[0].Selected || got[0].Fault != "" {
		t.Fatalf("off: %+v", got)
	}
	// Unsupported mode
	got = a.sources(&climate.Snapshot{TemperatureUnit: "°C", Entities: map[string]climate.Entity{
		"climate.test": {State: "fan_only", Attributes: healthyAttrs},
	}})
	if len(got) != 1 || got[0].Selected || got[0].Fault != "unsupported_mode" {
		t.Fatalf("fan_only: %+v", got)
	}
	// Unavailable entity with empty attributes must report "unavailable", not "incompatible_metadata".
	got = a.sources(&climate.Snapshot{TemperatureUnit: "°C", Entities: map[string]climate.Entity{
		"climate.test": {State: "unavailable", Attributes: map[string]json.RawMessage{}},
	}})
	if len(got) != 1 || got[0].Selected || got[0].Fault != "unavailable" {
		t.Fatalf("unavailable empty attrs: %+v", got)
	}
}

func TestSourcesConcurrentWithPersistLimits(t *testing.T) {
	a, _ := newTestAdapter(t)
	snap := &climate.Snapshot{TemperatureUnit: "°C", Entities: map[string]climate.Entity{
		"climate.test": {State: "heat", Attributes: map[string]json.RawMessage{
			"supported_features": json.RawMessage(`1`),
			"hvac_modes":         json.RawMessage(`["heat","off"]`),
			"min_temp":           json.RawMessage(`5`),
			"max_temp":           json.RawMessage(`25`),
			"target_temp_step":   json.RawMessage(`0.5`),
			"temperature":        json.RawMessage(`21`),
		}},
	}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 50 {
			a.savedMu.Lock()
			a.saved = map[string]thermostat.Approval{
				"heat": {
					Limits: device.Limits{Min: "16", Max: "24"},
					Range:  device.Range{Min: "16", Max: "23", Precision: "0.5"},
				},
			}
			a.savedMu.Unlock()
		}
	}()
	for range 50 {
		_ = a.sources(snap)
	}
	<-done
}
