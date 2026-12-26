package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/brokerclient"
	"github.com/miron4dev/alisa-ha-adapter/internal/brokerproto"
	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
)

// checkBudget bounds the whole operator `check` CLI run across all configured
// entities, while each individual HA request remains capped at 1.5s inside
// homeassistant.Client.
var checkBudget = 15 * time.Second

// Keep the read errors alongside the observations so that every dependent
// gets a diagnostic and independent selectors can still be evaluated.
type observations struct {
	climate.Snapshot
	failures map[string]error
	unitErr  error
}

func readSources(client *homeassistant.Client, reg *device.Registry) observations {
	ctx, cancel := context.WithTimeout(context.Background(), checkBudget)
	defer cancel()
	var s observations
	s.Entities = make(map[string]climate.Entity)
	s.failures = make(map[string]error)
	if reg.NeedsTemperatureUnit() {
		s.TemperatureUnit, s.unitErr = client.TemperatureUnit(ctx)
	}
	// A rejected credential applies to the whole installation. Avoid
	// repeated authentication failures, even with many configured sources.
	rejected := errors.Is(s.unitErr, homeassistant.ErrUnauthorized)
	for _, id := range reg.Subscription() {
		if rejected {
			s.failures[id] = homeassistant.ErrUnauthorized
			continue
		}
		e, err := client.Read(ctx, id)
		switch {
		case err != nil:
			s.failures[id] = err
			rejected = errors.Is(err, homeassistant.ErrUnauthorized)
		case e.State == "":
			s.failures[id] = homeassistant.ErrResponse
		default:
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
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	s := readSources(client, reg)
	code := 0
	report := func(label string, err error) {
		switch {
		case err == nil:
			_, _ = fmt.Fprintln(stdout, "OK", label)
		case errors.Is(err, climate.ErrUnavailable), errors.Is(err, thermostat.ErrUnavailable):
			_, _ = fmt.Fprintln(stderr, "warning:", label, "temporarily unavailable")
		default:
			_, _ = fmt.Fprintln(stderr, "error:", label, err)
			code = 1
		}
	}
	for _, d := range reg.Devices() {
		switch d.Type() {
		case device.Thermostat:
			id, limits, _ := d.Thermostat()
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
		case device.ClimateSensor:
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
	}
	return code
}

func checkBroker(cfg config.Broker, reg *device.Registry, stdout, stderr io.Writer) int {
	client, err := brokerclient.New(cfg, brokerclient.ClientOptions{})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkBudget)
	defer cancel()
	snap, err := client.Check(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: broker check failed: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "OK broker installation_fp=%s generation=%d ready=%v\n",
		hex.EncodeToString(snap.InstallationFP[:6]), snap.Generation, snap.Ready)
	byID := make(map[string]brokerproto.SnapshotDevice, len(snap.Devices))
	for _, sd := range snap.Devices {
		byID[sd.ID] = sd
	}
	code := 0
	if !snap.Ready {
		_, _ = fmt.Fprintf(stderr, "error: broker snapshot not ready (fault=%s)\n", snap.Fault)
		code = 1
	}
	for _, d := range reg.Devices() {
		sd, ok := byID[d.ID()]
		if !ok {
			_, _ = fmt.Fprintf(stderr, "error: %s missing from broker catalog\n", d.ID())
			code = 1
			continue
		}
		if sd.Type != d.Type() {
			_, _ = fmt.Fprintf(stderr, "error: %s type mismatch (adapter=%s broker=%s)\n", d.ID(), d.Type(), sd.Type)
			code = 1
			continue
		}
		if sd.Online {
			_, _ = fmt.Fprintf(stdout, "OK %s (%s)\n", d.ID(), d.Type())
		} else {
			_, _ = fmt.Fprintf(stderr, "warning: %s temporarily unavailable (%s)\n", d.ID(), sd.Fault)
		}
	}
	return code
}
