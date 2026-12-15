package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
)

const (
	Thermostat    = "thermostat"
	ClimateSensor = "sensor.climate"
)

type Device struct {
	ID, Type, Name, Room string
	Entity               string
	// Keep the original decimals for exact grid arithmetic. Empty Step means use HA metadata.
	Min, Max, Step json.Number
	Properties     map[string]Reading
}

type Reading struct {
	Primary  Selector
	Fallback *Selector
}

type Selector struct {
	Entity, Attribute string
}

var (
	decimal  = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?$`)
	entityID = regexp.MustCompile(`^(climate|sensor)\.[a-z0-9]+(_[a-z0-9]+)*$`)
)

func validateDevices(devices []Device) error {
	if len(devices) < 1 || len(devices) > 301 {
		return errors.New("devices: expected 1 to 301 devices")
	}
	ids := make(map[string]bool)
	writers := make(map[string]string)
	for i, d := range devices {
		if !identifier.MatchString(d.ID) {
			return fmt.Errorf("devices[%d].id: invalid or missing identifier", i)
		}
		if ids[d.ID] {
			return fmt.Errorf("duplicate device id %s", d.ID)
		}
		ids[d.ID] = true
		if d.Name == "" || d.Room == "" {
			return fmt.Errorf("device %s: name and room are required", d.ID)
		}
		switch d.Type {
		case Thermostat:
			if err := d.validateThermostat(); err != nil {
				return fmt.Errorf("device %s: %w", d.ID, err)
			}
			if first, ok := writers[d.Entity]; ok {
				return fmt.Errorf("devices %s and %s both write to %s", first, d.ID, d.Entity)
			}
			writers[d.Entity] = d.ID
		case ClimateSensor:
			if err := d.validateSensor(); err != nil {
				return fmt.Errorf("device %s: %w", d.ID, err)
			}
		default:
			return fmt.Errorf("device %s: type must be thermostat or sensor.climate", d.ID)
		}
	}
	return nil
}

func (d Device) validateThermostat() error {
	if d.Properties != nil {
		return errors.New("thermostat cannot have properties")
	}
	if !ValidEntityID(d.Entity) || !strings.HasPrefix(d.Entity, "climate.") {
		return errors.New("expected one climate entity")
	}
	min, ok := new(big.Rat).SetString(string(d.Min))
	if !ok {
		return errors.New("min is required")
	}
	max, ok := new(big.Rat).SetString(string(d.Max))
	if !ok || max.Cmp(min) <= 0 {
		return errors.New("max is required and must exceed min")
	}
	if d.Step != "" {
		step, ok := new(big.Rat).SetString(string(d.Step))
		if !ok || step.Sign() <= 0 || step.Cmp(new(big.Rat).Sub(max, min)) > 0 {
			return errors.New("step must be positive and allow at least two setpoints")
		}
	}
	return nil
}

func (d Device) validateSensor() error {
	if d.Entity != "" || d.Min != "" || d.Max != "" || d.Step != "" {
		return errors.New("sensor.climate cannot have entity, min, max or step")
	}
	if len(d.Properties) == 0 {
		return errors.New("sensor.climate requires nonempty properties")
	}
	for property, r := range d.Properties {
		if property != "temperature" && property != "humidity" && property != "co2_level" {
			return errors.New("properties allow only temperature, humidity and co2_level")
		}
		if !r.Primary.valid(property) {
			return fmt.Errorf("%s.primary: invalid entity or attribute", property)
		}
		if r.Fallback != nil && (!r.Fallback.valid(property) || *r.Fallback == r.Primary) {
			return fmt.Errorf("%s.fallback: expected a valid selector distinct from primary", property)
		}
	}
	return nil
}

func (s Selector) valid(property string) bool {
	if !ValidEntityID(s.Entity) {
		return false
	}
	if strings.HasPrefix(s.Entity, "sensor.") {
		return s.Attribute == ""
	}
	return property != "co2_level" && s.Attribute == "current_"+property
}

// ValidEntityID reports whether id is a supported HA entity and a single safe path segment.
func ValidEntityID(id string) bool { return entityID.MatchString(id) }
