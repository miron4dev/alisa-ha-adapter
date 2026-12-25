package device

import (
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
)

func TestCompileLogical(t *testing.T) {
	reg, err := CompileLogical([]config.Device{
		{ID: "t1", Type: config.Thermostat, Name: "Heater", Room: "Living"},
		{ID: "s1", Type: config.ClimateSensor, Name: "Air", Room: "Living", LogicalProperties: []string{"co2_level", "temperature", "humidity"}},
	})
	if err != nil {
		t.Fatalf("CompileLogical valid: %v", err)
	}
	if len(reg.Subscription()) != 0 {
		t.Fatalf("expected 0 HA entities in logical registry, got %v", reg.Subscription())
	}
	t1, err := reg.Lookup("t1")
	if err != nil {
		t.Fatalf("Lookup t1: %v", err)
	}
	if entity, _, ok := t1.Thermostat(); !ok || entity != "" {
		t.Fatalf("expected logical thermostat with empty entity, got ok=%v entity=%q", ok, entity)
	}
	if _, err := t1.Resolve("devices.capabilities.range", "temperature"); err != nil {
		t.Fatalf("Resolve thermostat range: %v", err)
	}
	s1, err := reg.Lookup("s1")
	if err != nil {
		t.Fatalf("Lookup s1: %v", err)
	}
	// Readings must be normalized in canonical publication order: temperature, humidity, co2_level.
	rs := s1.Readings()
	if len(rs) != 3 || rs[0].Property != Temperature || rs[1].Property != Humidity || rs[2].Property != CO2 {
		t.Fatalf("unexpected canonical readings order: %+v", rs)
	}

	// Reject HA fields, empty/duplicate/unknown properties, duplicate IDs, missing fields.
	badCases := [][]config.Device{
		nil,
		{{ID: "", Type: config.Thermostat, Name: "N", Room: "R"}},
		{{ID: "d", Type: config.Thermostat, Name: "N", Room: "R"}, {ID: "d", Type: config.Thermostat, Name: "N", Room: "R"}},
		{{ID: "t", Type: config.Thermostat, Name: "N", Room: "R", Entity: "climate.x"}},
		{{ID: "t", Type: config.Thermostat, Name: "N", Room: "R", Min: "16", Max: "24"}},
		{{ID: "t", Type: config.Thermostat, Name: "N", Room: "R", LogicalProperties: []string{"temperature"}}},
		{{ID: "s", Type: config.ClimateSensor, Name: "N", Room: "R"}},
		{{ID: "s", Type: config.ClimateSensor, Name: "N", Room: "R", LogicalProperties: []string{"temperature", "temperature"}}},
		{{ID: "s", Type: config.ClimateSensor, Name: "N", Room: "R", LogicalProperties: []string{"pressure"}}},
		{{ID: "x", Type: "unknown", Name: "N", Room: "R"}},
	}
	for i, tc := range badCases {
		if _, err := CompileLogical(tc); err == nil {
			t.Fatalf("case %d: expected CompileLogical error", i)
		}
	}
}
