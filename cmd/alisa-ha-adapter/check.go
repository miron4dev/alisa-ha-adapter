package main

import (
	"context"
	"fmt"
	"io"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
)

// Only climate temperatures depend on the installation's temperature unit.
func needsUnit(reg *device.Registry) bool {
	for _, d := range reg.Devices() {
		if d.Type() == device.Thermostat {
			return true
		}
		for _, reading := range d.Readings() {
			for _, src := range reading.Sources {
				if reading.Property == device.Temperature && src.Attribute != "" {
					return true
				}
			}
		}
	}
	return false
}

// Keep the read errors alongside the observations so that every dependent
// gets a diagnostic and independent selectors can still be evaluated.
type observations struct {
	climate.Snapshot
	failures map[string]error
	unitErr  error
}

func readSources(client *homeassistant.Client, reg *device.Registry) observations {
	ctx, cancel := homeassistant.WithBudget(context.Background())
	defer cancel()
	var s observations
	s.Entities = make(map[string]climate.Entity)
	s.failures = make(map[string]error)
	if needsUnit(reg) {
		s.TemperatureUnit, s.unitErr = client.TemperatureUnit(ctx)
	}
	// A rejected credential applies to the whole installation. Avoid
	// repeated authentication failures, even with many configured sources.
	rejected := s.unitErr == homeassistant.ErrUnauthorized
	for _, id := range reg.Subscription() {
		if rejected {
			s.failures[id] = homeassistant.ErrUnauthorized
			continue
		}
		e, err := client.Read(ctx, id)
		if err != nil {
			s.failures[id] = err
			rejected = err == homeassistant.ErrUnauthorized
		} else if e.State == "" {
			s.failures[id] = homeassistant.ErrResponse
		} else {
			s.Entities[id] = e
		}
	}
	return s
}

func (s observations) failure(id string, usesUnit bool) error {
	if err := s.failures[id]; err != nil {
		return err
	}
	if usesUnit && s.unitErr != nil {
		return fmt.Errorf("HA installation temperature unit: %w", s.unitErr)
	}
	return nil
}

func check(ha config.HomeAssistant, reg *device.Registry, stdout, stderr io.Writer) int {
	client, err := homeassistant.New(ha, reg)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	s := readSources(client, reg)
	code := 0
	report := func(label string, err error) {
		switch err {
		case nil:
			fmt.Fprintln(stdout, "OK", label)
		case climate.ErrUnavailable, thermostat.ErrUnavailable:
			fmt.Fprintln(stderr, "warning:", label, "temporarily unavailable")
		default:
			fmt.Fprintln(stderr, "error:", label, err)
			code = 1
		}
	}
	for _, d := range reg.Devices() {
		if id, limits, ok := d.Thermostat(); ok {
			label := fmt.Sprintf("%s target %s.temperature", d.ID(), id)
			if failure := s.failure(id, true); failure != nil {
				report(label, failure)
				continue
			}
			e := s.Entities[id]
			r, err := thermostat.Preview(limits, thermostat.Snapshot{Unit: s.TemperatureUnit, State: e.State, Attributes: e.Attributes})
			if r.Min != "" {
				label += fmt.Sprintf(" effective range %s–%s °C, step %s (configured %s–%s)", r.Min, r.Max, r.Precision, limits.Min, limits.Max)
			}
			report(label, err)
			continue
		}
		_, selections := climate.Map(d, &s.Snapshot)
		for _, sel := range selections {
			for i, src := range sel.Sources {
				role := "primary"
				if i > 0 {
					role = "fallback"
				}
				name := src.Selector.Entity
				err := src.Err
				if failure := s.failure(name, sel.Property == device.Temperature && src.Selector.Attribute != ""); failure != nil {
					err = failure
				}
				if src.Selector.Attribute != "" {
					name += "." + src.Selector.Attribute
				}
				if i == sel.Winner {
					name += " (selected)"
				}
				report(fmt.Sprintf("%s %s %s %s", d.ID(), sel.Property, role, name), err)
			}
		}
	}
	return code
}
