package main

import (
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

const living = "climate.living_room"
const wall = "sensor.wall_probe"
const injectedError = `{"message":"Bearer mir38-upstream https://ha.test/?code=mir38-code session=mir38-cookie"}`

var filters = map[string][]string{
	"adapter":   {zone},
	"shared":    {zone},
	"studio":    {zone, wall},
	"household": {living, "sensor.switchbot_co2", "sensor.switchbot_humidity", "sensor.switchbot_temperature", "sensor.tado_humidity"},
}

func entity(id string) (string, map[string]any) {
	switch id {
	case zone, living:
		return "heat", map[string]any{
			"temperature": 20, "current_temperature": 19, "current_humidity": 46,
			"min_temp": 18, "max_temp": 22, "target_temp_step": 0.5,
			"supported_features": 385, "hvac_modes": []string{"off", "heat"},
		}
	case "sensor.switchbot_co2":
		return "550", map[string]any{"unit_of_measurement": "ppm"}
	case "sensor.tado_humidity", "sensor.switchbot_humidity":
		return "50", map[string]any{"unit_of_measurement": "%"}
	default:
		return "20", map[string]any{"unit_of_measurement": "°C"}
	}
}

func snapshot(name string) simulator.Frame {
	return buildSnapshot(name, false)
}

func buildSnapshot(name string, restarted bool) simulator.Frame {
	entries := map[string]map[string]any{}
	for _, id := range filters[name] {
		state, attrs := entity(id)
		if restarted {
			switch id {
			case humidity:
				state = "unavailable"
			case living:
				attrs["temperature"] = 21
			}
		}
		entries[id] = map[string]any{"s": state, "a": attrs}
	}
	return simulator.CompactAddFrame(entries)
}

func (m mock) stubRead(path string, status int, body string) error {
	token, err := os.ReadFile("/roots/ha_token")
	if err != nil {
		return err
	}
	mapping := fmt.Sprintf(`{"request":{"method":"GET","url":%q,"headers":{"Authorization":{"equalTo":%q}}},
 "response":{"status":%d,"jsonBody":%s}}`, path, "Bearer "+string(token), status, body)
	return m.admin("POST", "mappings", mapping, nil)
}

func (m mock) unit() error { return m.stubRead("/api/config", 200, simulator.ConfigUnitJSON("°C")) }

func (m mock) expectReads(paths ...string) error {
	ops := make([]operation, len(paths))
	for i, path := range paths {
		ops[i] = operation{Method: "GET", URL: path}
	}
	if m.verifyJournal(ops...) != nil {
		return errJournal
	}
	return nil
}

func (m mock) verifyReads(paths ...string) error {
	if err := m.expectReads(paths...); err != nil {
		return err
	}
	return m.reset()
}

func subscriptionOK(r simulator.Record, filter []string) bool {
	return !r.Unexpected && r.Authorized && r.ID > 0 && !r.At.IsZero() && len(filter) > 0 && slices.Equal(r.Entities, filter)
}

func (m mock) runtime(action string) error {
	op, name, _ := strings.Cut(action, "-")
	if op == "begin" || op == "script" {
		// Programming a new script clears its journal. Never erase an
		// unexpected attempt made during init, check or offline recovery.
		if records, err := journal(); err != nil || len(records) != 0 {
			return errSubscription
		}
	}
	switch op {
	case "matrix":
		return m.matrix(name)
	case "script":
		return m.script(name)
	case "audit":
		return m.audit(name)
	case "push":
		return push(name)
	case "check", "checked":
		return m.checkCase(name, op == "checked")
	case "begin":
		if len(filters[name]) == 0 {
			return errAssertion
		}
		if err := m.unit(); err != nil {
			return err
		}
		return program(simulator.Session{Frames: []simulator.Frame{snapshot(name)}})
	case "end":
		records, err := journal()
		if err != nil || len(records) != 1 || !subscriptionOK(records[0], filters[name]) {
			return errSubscription
		}
		if err := m.verifyReads("/api/config"); err != nil {
			return err
		}
		return program()
	case "tokens":
		return tokenScenario(name)
	case "replay":
		return replayScenario(name)
	case "restore":
		return restoreScenario(name)
	case "identity":
		return identityScenario(name)
	case "actions":
		return m.actions(name)
	case "discovery":
		return m.discoveryScenario(name)
	case "pairing":
		return pairing(name)
	case "public":
		return publicProbe(name)
	}
	return errAssertion
}

// Force a new verified handshake for every probe, including during reload.
func publicProbe(name string) error {
	m, err := newMock("adapter:8443", "adapter")
	if err != nil {
		return err
	}
	tr := m.client.Transport.(*http.Transport)
	tr.DisableKeepAlives = true
	pem, err := os.ReadFile("/roots/rotated.pem")
	if err != nil || !tr.TLSClientConfig.RootCAs.AppendCertsFromPEM(pem) {
		return errAssertion
	}
	if name == "private" {
		for _, path := range []string{"/healthz", "/health", "/init", "/recover", "/control.sock", "/v1.0/user/devices?code=mir38-code"} {
			req, err := http.NewRequest("GET", "https://"+m.host+path, nil)
			if err != nil {
				return err
			}
			req.Header.Set("X-Request-Id", "mir38-request")
			req.Header.Set("Cookie", "session=mir38-cookie")
			req.Header.Set("Authorization", "Bearer mir38-user")
			resp, err := m.client.Do(req)
			if err != nil {
				return err
			}
			_ = resp.Body.Close()
			want := 404
			if strings.HasPrefix(path, "/v1.0/user/") {
				want = 401
				if resp.Header.Get("WWW-Authenticate") != "Bearer" {
					return errAssertion
				}
			}
			if resp.StatusCode != want || resp.Header.Get("Location") != "" {
				return errAssertion
			}
		}
	}
	deadline := time.Now().Add(75 * time.Second)
	for {
		resp, err := m.request("HEAD", "/v1.0", "", false)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 200 || resp.Header.Get("Location") != "" {
			return errAssertion
		}
		serial := resp.TLS.PeerCertificates[0].SerialNumber.Int64()
		if name == "rotate" && serial == 3 {
			return nil
		}
		if serial != 2 || time.Now().After(deadline) {
			return errAssertion
		}
		if name != "rotate" {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (m mock) checkCase(name string, verify bool) error {
	ids := filters[name]
	if mappingFilters[name] != nil {
		ids = mappingFilters[name]
	}
	if ids == nil {
		switch name {
		case "unavailable", "unauthorized", "incompatible", "missing":
			ids = filters["household"]
		default:
			return errAssertion
		}
	}
	paths := []string{"/api/config"}
	if !verify {
		if err := m.unit(); err != nil {
			return err
		}
	}
	for _, id := range ids {
		path := "/api/states/" + id
		paths = append(paths, path)
		state, attrs := entity(id)
		if mappingFilters[name] != nil {
			state, attrs = mappingEntity(id)
		}
		status := 200
		if id == humidity {
			switch name {
			case "missing":
				status = 404
			case "incompatible":
				attrs["unit_of_measurement"] = "°C"
			case "unavailable":
				state = "unavailable"
			}
		}
		if name == "unauthorized" {
			status = 401
		}
		if !verify {
			body := simulator.ClimateStateJSON(id, state, attrs)
			if status != 200 {
				body = injectedError
			}
			if err := m.stubRead(path, status, body); err != nil {
				return err
			}
		}
		if status == 401 {
			break
		}
	}
	if verify {
		return m.verifyReads(paths...)
	}
	return nil
}
