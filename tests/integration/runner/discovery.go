package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

const wantHouseholdDiscovery = `{"request_id":"example-42","payload":{"user_id":"owner","devices":[` +
	`{"id":"living-heat","name":"Heating","room":"Living room","type":"devices.types.thermostat","capabilities":[{"type":"devices.capabilities.range","retrievable":true,"reportable":true,"parameters":{"instance":"temperature","unit":"unit.temperature.celsius","random_access":true,"range":{"min":16,"max":24,"precision":0.5}}}],"status_info":{"reportable":true}},` +
	`{"id":"living-air","name":"Room climate","room":"Living room","type":"devices.types.sensor.climate","properties":[` +
	`{"type":"devices.properties.float","retrievable":true,"reportable":true,"parameters":{"instance":"temperature","unit":"unit.temperature.celsius"}},` +
	`{"type":"devices.properties.float","retrievable":true,"reportable":true,"parameters":{"instance":"humidity","unit":"unit.percent"}},` +
	`{"type":"devices.properties.float","retrievable":true,"reportable":true,"parameters":{"instance":"co2_level","unit":"unit.ppm"}}` +
	`],"status_info":{"reportable":true}}` +
	`]}}`

const wantStudioDiscovery = `{"request_id":"example-42","payload":{"user_id":"owner","devices":[` +
	`{"id":"studio-control","name":"Heating","room":"Studio","type":"devices.types.thermostat","capabilities":[{"type":"devices.capabilities.range","retrievable":true,"reportable":true,"parameters":{"instance":"temperature","unit":"unit.temperature.celsius","random_access":true,"range":{"min":17,"max":23,"precision":0.5}}}],"status_info":{"reportable":true}},` +
	`{"id":"studio-air","name":"Air","room":"Studio","type":"devices.types.sensor.climate","properties":[` +
	`{"type":"devices.properties.float","retrievable":true,"reportable":true,"parameters":{"instance":"temperature","unit":"unit.temperature.celsius"}},` +
	`{"type":"devices.properties.float","retrievable":true,"reportable":true,"parameters":{"instance":"humidity","unit":"unit.percent"}}` +
	`],"status_info":{"reportable":true}}` +
	`]}}`

func discoveryHouseholdFrame() simulator.Frame {
	return simulator.CompactAddFrame(map[string]map[string]any{
		"climate.living_room": {
			"s": "heat",
			"a": map[string]any{
				"hvac_modes":          []string{"off", "heat"},
				"min_temp":            5,
				"max_temp":            25,
				"target_temp_step":    0.5,
				"current_temperature": 20.4,
				"temperature":         21,
				"current_humidity":    52,
				"humidity":            60,
				"friendly_name":       "Living room",
				"supported_features":  385,
			},
		},
		"sensor.tado_humidity": {
			"s": "45",
			"a": map[string]any{"unit_of_measurement": "%", "device_class": "humidity"},
		},
		"sensor.switchbot_temperature": {
			"s": "19.8",
			"a": map[string]any{"unit_of_measurement": "°C", "device_class": "temperature"},
		},
		"sensor.switchbot_humidity": {
			"s": "46",
			"a": map[string]any{"unit_of_measurement": "%", "device_class": "humidity"},
		},
		"sensor.switchbot_co2": {
			"s": "735",
			"a": map[string]any{"unit_of_measurement": "ppm", "device_class": "carbon_dioxide"},
		},
	})
}

func discoveryStudioFrame() simulator.Frame {
	return simulator.CompactAddFrame(map[string]map[string]any{
		"climate.zone_7": {
			"s": "heat",
			"a": map[string]any{
				"hvac_modes":          []string{"off", "heat"},
				"min_temp":            5,
				"max_temp":            30,
				"current_temperature": 18,
				"temperature":         22,
				"current_humidity":    "38.5",
				"humidity":            50,
				"supported_features":  385,
			},
		},
		"sensor.wall_probe": {
			"s": "-2.25",
			"a": map[string]any{"unit_of_measurement": "°C"},
		},
	})
}

func pushFrame(f simulator.Frame) error {
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	resp, err := controlClient.Post("http://control/frame", "application/json", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return errStream
	}
	return nil
}

func yandexReq(client *http.Client, method, path, body, reqID, access string) (int, http.Header, []byte, error) {
	req, err := http.NewRequest(method, "https://adapter:8443"+path, strings.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	if reqID != "" {
		req.Header.Set("X-Request-Id", reqID)
	}
	if access != "" {
		req.Header.Set("Authorization", "Bearer "+access)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 5001))
	return resp.StatusCode, resp.Header, out, err
}

func noHALeak(body []byte) bool {
	for _, s := range []string{
		"climate.", "sensor.s", "sensor.t", "sensor.w", "current_temperature", "current_humidity",
		"friendly_name", "min_temp", "max_temp", "supported_features", "hvac_modes",
		"unit_of_measurement", "device_class", "custom_data", "switchbot", "tado", "zone_7", "wall_probe",
	} {
		if bytes.Contains(body, []byte(s)) {
			return false
		}
	}
	return true
}

func awaitQueryMatch(client *http.Client, access, reqBody, want string) error {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		status, _, body, err := yandexReq(client, "POST", "/v1.0/user/devices/query", reqBody, "poll-1", access)
		if err != nil {
			return err
		}
		if status == 200 && string(body) == want {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errAssertion
}

func awaitDiscoveryContains(client *http.Client, access, substr string) error {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		status, _, body, err := yandexReq(client, "GET", "/v1.0/user/devices", "", "poll-d", access)
		if err != nil {
			return err
		}
		if status == 200 && strings.Contains(string(body), substr) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errAssertion
}

func (m mock) discoveryScenario(step string) error {
	switch step {
	case "begin-household":
		if err := m.unit(); err != nil {
			return err
		}
		return program(simulator.Session{Frames: []simulator.Frame{discoveryHouseholdFrame()}})
	case "begin-edited":
		if err := m.unit(); err != nil {
			return err
		}
		return program(simulator.Session{Frames: []simulator.Frame{discoveryHouseholdFrame()}})
	case "begin-studio":
		if err := m.unit(); err != nil {
			return err
		}
		return program(simulator.Session{Frames: []simulator.Frame{discoveryStudioFrame()}})
	case "begin-solo":
		return program(simulator.Session{Frames: []simulator.Frame{discoveryStudioFrame()}})
	case "end-outage":
		if err := m.verifyJournal(); err != nil {
			return errJournal
		}
		return program()
	case "end-household", "end-studio":
		name := strings.TrimPrefix(step, "end-")
		records, err := journal()
		if err != nil || len(records) != 1 || !subscriptionOK(records[0], filters[name]) {
			return errSubscription
		}
		if err := m.verifyReads("/api/config"); err != nil {
			return err
		}
		return program()
	case "end-edited":
		records, err := journal()
		if err != nil || len(records) != 1 || !subscriptionOK(records[0], []string{living}) {
			return errSubscription
		}
		if err := m.verifyReads("/api/config"); err != nil {
			return err
		}
		return program()
	case "end-solo":
		records, err := journal()
		if err != nil || len(records) != 1 || !subscriptionOK(records[0], filters["studio"]) {
			return errSubscription
		}
		if err := m.verifyJournal(); err != nil {
			return errJournal
		}
		return program()
	}

	ad, err := newMock("adapter:8443", "adapter")
	if err != nil {
		return err
	}
	client := ad.client

	switch step {
	case "pre-ha":
		g, err := linkGrant(client, true, "basic")
		if err != nil {
			return err
		}
		if err := saveGrant("disc", g); err != nil {
			return err
		}
		// Verify denied requests fail cleanly with zero HA traffic.
		for _, tc := range []struct {
			method, path, body, reqID, token string
			want                             int
		}{
			{"GET", "/v1.0/user/devices", "", "r1", "", 401},
			{"GET", "/v1.0/user/devices", "", "r2", randomToken(), 401},
			{"POST", "/v1.0/user/devices/query", `{"devices":[{"id":"living-heat"}]}`, "r3", "", 401},
			{"POST", "/v1.0/user/devices/query", `{"devices":[{"id":"living-heat"}]}`, "r4", randomToken(), 401},
			{"GET", "/v1.0/user/devices", "", "", g.Access, 400},
			{"GET", "/v1.0/user/devices?access_token=bad", "", "r5", g.Access, 400},
			{"POST", "/v1.0/user/devices/query?foo=1&%66oo=2", `{"devices":[{"id":"living-heat"}]}`, "r6", g.Access, 400},
			{"POST", "/v1.0/user/devices", "", "r7", g.Access, 405},
			{"GET", "/v1.0/user/devices/query", "", "r8", g.Access, 405},
			{"GET", "/v1.0/user/unknown", "", "r9", g.Access, 404},
		} {
			status, hdr, body, err := yandexReq(client, tc.method, tc.path, tc.body, tc.reqID, tc.token)
			if err != nil || status != tc.want || len(body) != 0 {
				return errAssertion
			}
			if tc.want == 401 && hdr.Get("WWW-Authenticate") != "Bearer" {
				return errAssertion
			}
		}
		// No validated thermostat descriptor yet -> 500 with empty body.
		if status, _, body, err := yandexReq(client, "GET", "/v1.0/user/devices", "", "pre-d", g.Access); err != nil || status != 500 || len(body) != 0 {
			return errAssertion
		}
		// Query while HA is unavailable -> DEVICE_UNREACHABLE for configured, DEVICE_NOT_FOUND for unknown.
		const wantDown = `{"request_id":"pre-q","payload":{"devices":[{"id":"living-air","error_code":"DEVICE_UNREACHABLE"},{"id":"unknown-id","error_code":"DEVICE_NOT_FOUND"},{"id":"living-heat","error_code":"DEVICE_UNREACHABLE"}]}}`
		status, _, body, err := yandexReq(client, "POST", "/v1.0/user/devices/query", `{"devices":[{"id":"living-air"},{"id":"unknown-id"},{"id":"living-heat"}]}`, "pre-q", g.Access)
		if err != nil || status != 200 || string(body) != wantDown {
			return errAssertion
		}
		return m.verifyJournal()

	case "household":
		g, err := loadGrant("disc")
		if err != nil {
			return err
		}
		status, hdr, body, err := yandexReq(client, "GET", "/v1.0/user/devices", "", "example-42", g.Access)
		if err != nil || status != 200 || hdr.Get("Content-Type") != "application/json" || hdr.Get("Cache-Control") != "no-store" || string(body) != wantHouseholdDiscovery || !noHALeak(body) {
			return errAssertion
		}
		const mixedReq = `{"devices":[{"id":"living-air","custom_data":{"id":"living-heat","entity_id":"climate.secret"}},{"id":"unknown-id"},{"id":"living-heat","custom_data":{"override":true}}]}`
		const wantMixed = `{"request_id":"example-42","payload":{"devices":[` +
			`{"id":"living-air","properties":[` +
			`{"type":"devices.properties.float","state":{"instance":"temperature","value":20.4}},` +
			`{"type":"devices.properties.float","state":{"instance":"humidity","value":45}},` +
			`{"type":"devices.properties.float","state":{"instance":"co2_level","value":735}}` +
			`]},` +
			`{"id":"unknown-id","error_code":"DEVICE_NOT_FOUND"},` +
			`{"id":"living-heat","capabilities":[{"type":"devices.capabilities.range","state":{"instance":"temperature","value":21}}]}` +
			`]}}`
		status, hdr, body, err = yandexReq(client, "POST", "/v1.0/user/devices/query", mixedReq, "example-42", g.Access)
		if err != nil || status != 200 || hdr.Get("Content-Type") != "application/json" || string(body) != wantMixed || !noHALeak(body) {
			return errAssertion
		}

		const bothReq = `{"devices":[{"id":"living-heat"},{"id":"living-air"}]}`
		// B12/B13/B14: independent fallback failover, total loss, boundary rounding, unknown/off HVAC modes.
		if err := pushFrame(simulator.CompactChangeFrame(living, map[string]any{"a": map[string]any{"current_temperature": nil}})); err != nil {
			return err
		}
		if err := awaitQueryMatch(client, g.Access, bothReq,
			`{"request_id":"poll-1","payload":{"devices":[{"id":"living-heat","capabilities":[{"type":"devices.capabilities.range","state":{"instance":"temperature","value":21}}]},{"id":"living-air","properties":[{"type":"devices.properties.float","state":{"instance":"temperature","value":19.8}},{"type":"devices.properties.float","state":{"instance":"humidity","value":45}},{"type":"devices.properties.float","state":{"instance":"co2_level","value":735}}]}]}}`,
		); err != nil {
			return err
		}
		if err := pushFrame(simulator.CompactChangeFrame(humidity, map[string]any{"s": "unavailable"})); err != nil {
			return err
		}
		if err := awaitQueryMatch(client, g.Access, bothReq,
			`{"request_id":"poll-1","payload":{"devices":[{"id":"living-heat","capabilities":[{"type":"devices.capabilities.range","state":{"instance":"temperature","value":21}}]},{"id":"living-air","properties":[{"type":"devices.properties.float","state":{"instance":"temperature","value":19.8}},{"type":"devices.properties.float","state":{"instance":"humidity","value":46}},{"type":"devices.properties.float","state":{"instance":"co2_level","value":735}}]}]}}`,
		); err != nil {
			return err
		}
		for _, f := range []simulator.Frame{
			simulator.CompactChangeFrame("sensor.switchbot_temperature", map[string]any{"s": "unavailable"}),
			simulator.CompactChangeFrame("sensor.switchbot_humidity", map[string]any{"s": "101"}),
			simulator.CompactChangeFrame("sensor.switchbot_co2", map[string]any{"s": "0"}),
		} {
			if err := pushFrame(f); err != nil {
				return err
			}
		}
		if err := awaitQueryMatch(client, g.Access, bothReq,
			`{"request_id":"poll-1","payload":{"devices":[{"id":"living-heat","capabilities":[{"type":"devices.capabilities.range","state":{"instance":"temperature","value":21}}]},{"id":"living-air","error_code":"DEVICE_UNREACHABLE"}]}}`,
		); err != nil {
			return err
		}
		for _, f := range []simulator.Frame{
			simulator.CompactChangeFrame(humidity, map[string]any{"s": "0"}),
			simulator.CompactChangeFrame("sensor.switchbot_co2", map[string]any{"s": "1"}),
			simulator.CompactChangeFrame(living, map[string]any{"s": "unknown", "a": map[string]any{"current_temperature": -2.25}}),
		} {
			if err := pushFrame(f); err != nil {
				return err
			}
		}
		if err := awaitQueryMatch(client, g.Access, bothReq,
			`{"request_id":"poll-1","payload":{"devices":[{"id":"living-heat","error_code":"DEVICE_UNREACHABLE"},{"id":"living-air","properties":[{"type":"devices.properties.float","state":{"instance":"temperature","value":-2.3}},{"type":"devices.properties.float","state":{"instance":"humidity","value":0}},{"type":"devices.properties.float","state":{"instance":"co2_level","value":1}}]}]}}`,
		); err != nil {
			return err
		}
		if err := pushFrame(simulator.CompactChangeFrame(living, map[string]any{"s": "off", "a": map[string]any{"temperature": nil}})); err != nil {
			return err
		}
		if err := awaitQueryMatch(client, g.Access, bothReq,
			`{"request_id":"poll-1","payload":{"devices":[{"id":"living-heat","error_code":"DEVICE_OFF"},{"id":"living-air","properties":[{"type":"devices.properties.float","state":{"instance":"temperature","value":-2.3}},{"type":"devices.properties.float","state":{"instance":"humidity","value":0}},{"type":"devices.properties.float","state":{"instance":"co2_level","value":1}}]}]}}`,
		); err != nil {
			return err
		}

		// Narrow HA thermostat range to 17..23 -> discovery immediately narrows.
		if err := pushFrame(simulator.CompactChangeFrame(living, map[string]any{"s": "heat", "a": map[string]any{"temperature": 21, "min_temp": 17, "max_temp": 23}})); err != nil {
			return err
		}
		if err := awaitDiscoveryContains(client, g.Access, `"min":17,"max":23,"precision":0.5`); err != nil {
			return err
		}

		// Exact 5,000-byte vs 5,001-byte query response boundary (no truncation).
		var items []string
		for i := range 90 {
			items = append(items, fmt.Sprintf(`{"id":"u%03d"}`, i))
		}
		probeReq := `{"devices":[` + strings.Join(items, ",") + `]}`
		status, _, probeBody, err := yandexReq(client, "POST", "/v1.0/user/devices/query", probeReq, "a", g.Access)
		if err != nil || status != 200 {
			return errAssertion
		}
		delta := 5000 - len(probeBody) - 5
		if delta < 0 {
			return errAssertion
		}
		items[len(items)-1] = fmt.Sprintf(`{"id":"%s"}`, "u089"+strings.Repeat("x", delta))
		exactReq := `{"devices":[` + strings.Join(items, ",") + `]}`
		status, _, exactBody, err := yandexReq(client, "POST", "/v1.0/user/devices/query", exactReq, "rrrrrr", g.Access)
		if err != nil || status != 200 || len(exactBody) != 5000 || !json.Valid(exactBody) {
			return errAssertion
		}
		status, _, overBody, err := yandexReq(client, "POST", "/v1.0/user/devices/query", exactReq, "rrrrrrr", g.Access)
		if err != nil || status != 400 || len(overBody) != 0 {
			return errAssertion
		}
		return nil

	case "outage":
		g, err := loadGrant("disc")
		if err != nil {
			return err
		}
		// Last validated narrowed descriptor survives HA outage, while queries return DEVICE_UNREACHABLE.
		status, _, body, err := yandexReq(client, "GET", "/v1.0/user/devices", "", "out-d", g.Access)
		if err != nil || status != 200 || !strings.Contains(string(body), `"min":17,"max":23,"precision":0.5`) {
			return errAssertion
		}
		status, _, body, err = yandexReq(client, "POST", "/v1.0/user/devices/query", `{"devices":[{"id":"living-heat"},{"id":"living-air"}]}`, "out-q", g.Access)
		if err != nil || status != 200 || string(body) != `{"request_id":"out-q","payload":{"devices":[{"id":"living-heat","error_code":"DEVICE_UNREACHABLE"},{"id":"living-air","error_code":"DEVICE_UNREACHABLE"}]}}` {
			return errAssertion
		}
		return nil

	case "post-restart":
		g, err := loadGrant("disc")
		if err != nil {
			return err
		}
		// Wide HA (5..25) after clean restart must NOT silently widen narrowed 17..23 range.
		status, _, body, err := yandexReq(client, "GET", "/v1.0/user/devices", "", "post-d", g.Access)
		if err != nil || status != 200 || !strings.Contains(string(body), `"min":17,"max":23,"precision":0.5`) {
			return errAssertion
		}
		return nil

	case "edited":
		g, err := loadGrant("disc")
		if err != nil {
			return err
		}
		status, _, body, err := yandexReq(client, "GET", "/v1.0/user/devices", "", "edit-d", g.Access)
		if err != nil || status != 200 || !strings.Contains(string(body), `"name":"Radiator"`) || strings.Contains(string(body), "living-air") || !strings.Contains(string(body), `"min":17,"max":23,"precision":0.5`) {
			return errAssertion
		}
		const wantEdited = `{"request_id":"edit-q","payload":{"devices":[{"id":"living-air","error_code":"DEVICE_NOT_FOUND"},{"id":"living-heat","capabilities":[{"type":"devices.capabilities.range","state":{"instance":"temperature","value":21}}]}]}}`
		status, _, body, err = yandexReq(client, "POST", "/v1.0/user/devices/query", `{"devices":[{"id":"living-air"},{"id":"living-heat"}]}`, "edit-q", g.Access)
		if err != nil || status != 200 || string(body) != wantEdited {
			return errAssertion
		}
		return nil

	case "studio":
		g, err := loadGrant("disc")
		if err != nil {
			return err
		}
		status, _, body, err := yandexReq(client, "GET", "/v1.0/user/devices", "", "example-42", g.Access)
		if err != nil || status != 200 || string(body) != wantStudioDiscovery || !noHALeak(body) {
			return errAssertion
		}
		const wantStudioQuery = `{"request_id":"example-42","payload":{"devices":[` +
			`{"id":"studio-control","capabilities":[{"type":"devices.capabilities.range","state":{"instance":"temperature","value":22}}]},` +
			`{"id":"studio-air","properties":[` +
			`{"type":"devices.properties.float","state":{"instance":"temperature","value":-2.3}},` +
			`{"type":"devices.properties.float","state":{"instance":"humidity","value":39}}` +
			`]},` +
			`{"id":"living-heat","error_code":"DEVICE_NOT_FOUND"}` +
			`]}}`
		status, _, body, err = yandexReq(client, "POST", "/v1.0/user/devices/query", `{"devices":[{"id":"studio-control"},{"id":"studio-air"},{"id":"living-heat"}]}`, "example-42", g.Access)
		if err != nil || status != 200 || string(body) != wantStudioQuery || !noHALeak(body) {
			return errAssertion
		}
		return nil

	case "solo":
		g, err := loadGrant("disc")
		if err != nil {
			return err
		}
		const wantSoloDiscovery = `{"request_id":"solo-d","payload":{"user_id":"owner","devices":[{"id":"studio-air","name":"Air","room":"Studio","type":"devices.types.sensor.climate","properties":[{"type":"devices.properties.float","retrievable":true,"reportable":true,"parameters":{"instance":"temperature","unit":"unit.temperature.celsius"}},{"type":"devices.properties.float","retrievable":true,"reportable":true,"parameters":{"instance":"humidity","unit":"unit.percent"}}],"status_info":{"reportable":true}}]}}`
		status, _, body, err := yandexReq(client, "GET", "/v1.0/user/devices", "", "solo-d", g.Access)
		if err != nil || status != 200 || string(body) != wantSoloDiscovery || !noHALeak(body) {
			return errAssertion
		}
		const wantSoloQuery = `{"request_id":"solo-q","payload":{"devices":[{"id":"studio-air","properties":[{"type":"devices.properties.float","state":{"instance":"temperature","value":-2.3}},{"type":"devices.properties.float","state":{"instance":"humidity","value":39}}]},{"id":"studio-control","error_code":"DEVICE_NOT_FOUND"}]}}`
		status, _, body, err = yandexReq(client, "POST", "/v1.0/user/devices/query", `{"devices":[{"id":"studio-air"},{"id":"studio-control"}]}`, "solo-q", g.Access)
		if err != nil || status != 200 || string(body) != wantSoloQuery || !noHALeak(body) {
			return errAssertion
		}
		return nil
	}
	return errAssertion
}
