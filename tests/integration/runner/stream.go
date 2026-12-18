package main

import (
	"bytes"
	"encoding/json"

	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

const humidity = "sensor.tado_humidity"

func (m mock) script(name string) error {
	ready := simulator.Session{Frames: []simulator.Frame{snapshot("household")}}
	if name == "rest" {
		if err := m.stubRead("/api/config", 401, injectedError); err != nil {
			return err
		}
		return program(ready)
	}
	if err := m.unit(); err != nil {
		return err
	}
	switch name {
	case "auth":
		return program(simulator.Session{RejectAuth: true})
	case "upgrade":
		return program(simulator.Session{Status: 401})
	case "setup":
		bad := snapshot("household")
		bad.ID = 999
		return program(
			simulator.Session{Status: 503},
			simulator.Session{RejectSubscription: true},
			simulator.Session{}, // missing snapshot
			simulator.Session{Frames: []simulator.Frame{bad}},
			simulator.Session{OmitResult: true, Frames: ready.Frames},
			simulator.Session{ResultID: 999},
			ready, ready, // malformed patch followed by a fresh subscription
		)
	case "loss":
		stalled := ready
		stalled.StallHeartbeat = true
		return program(ready, stalled, ready)
	}
	return errAssertion
}

func (m mock) audit(name string) error {
	records, err := journal()
	if err != nil {
		return err
	}
	// Each accepted snapshot permits exactly one installation-unit GET.
	var count, unsubscribed, reads int
	switch name {
	case "auth", "upgrade":
		count, unsubscribed = 1, 1
	case "rest":
		count, reads = 1, 1
	case "setup":
		count, unsubscribed, reads = 8, 1, 2
	case "loss":
		count, reads = 3, 3
	case "restart":
		count, reads = 1, 4 // WireMock survives the HA restart.
	default:
		return errAssertion
	}
	if len(records) != count {
		return errSubscription
	}
	for i, r := range records {
		if i > 0 && r.At.Before(records[i-1].At) {
			return errSubscription
		}
		if i < unsubscribed {
			if r.Unexpected || r.Authorized || r.ID != 0 || len(r.Entities) != 0 {
				return errSubscription
			}
		} else if !subscriptionOK(r, filters["household"]) {
			return errSubscription
		}
	}
	paths := make([]string, reads)
	for i := range paths {
		paths[i] = "/api/config"
	}
	if name == "loss" {
		// Preserve the live session until the simulator container stops.
		if records[1].Pings < 1 {
			return errSubscription
		}
		return m.expectReads(paths...)
	}
	if err := m.verifyReads(paths...); err != nil {
		return err
	}
	return program()
}

func push(name string) error {
	var f simulator.Frame
	switch name {
	case "unrelated":
		f = simulator.EntityChanges(zone)[1]
	case "delete":
		f = simulator.CompactChangeFrame(living, map[string]any{"a": map[string]any{"temperature": 21}}, "current_temperature")
	case "restore":
		f = simulator.CompactChangeFrame(living, map[string]any{"a": map[string]any{"current_temperature": 19.5}})
	case "remove":
		f = simulator.CompactRemoveFrame(humidity)
	case "add":
		state, attrs := entity(humidity)
		f = simulator.CompactAddFrame(map[string]map[string]any{humidity: {"s": state, "a": attrs}})
	case "malformed":
		f.Event = json.RawMessage(`{"c":{"climate.living_room":{"+":{"a":{"temperature":22}}},"sensor.tado_humidity":{"-":{"a":"mir38-bad-patch"}}}}`)
	case "interrupt":
		f = simulator.CompactChangeFrame(humidity, map[string]any{"s": "unavailable"})
		f.Interrupt = true
	default:
		return errAssertion
	}
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	resp, err := controlClient.Post("http://control/frame", "application/json", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 204 {
		return errStream
	}
	return nil
}
