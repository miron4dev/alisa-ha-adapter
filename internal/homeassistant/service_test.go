package homeassistant

import (
	"encoding/json"
	"io"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

func planned(t *testing.T, c *Client) thermostat.Plan {
	t.Helper()
	d, err := c.registry.Lookup("heater")
	if err != nil {
		t.Fatal(err)
	}
	s := thermostat.Snapshot{Current: true, Confirmed: true, Unit: "°C", State: "heat", Attributes: map[string]json.RawMessage{
		"min_temp": []byte("17"), "max_temp": []byte("23"), "target_temp_step": []byte("0.5"),
		"temperature": []byte("19"), "supported_features": []byte("1"),
	}}
	p, err := thermostat.Prepare(d, thermostat.Approval{}, s, thermostat.Request{
		Capability: "devices.capabilities.range", Instance: "temperature", Value: []byte("20.25"),
	})
	if err != nil || p.Write == nil {
		t.Fatalf("plan failed: %v", err)
	}
	return p
}

func TestService(t *testing.T) {
	const changed = `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":20.50}}`
	const other = `{"entity_id":"light.other","state":"on","attributes":{}}`
	for _, tc := range []struct {
		name, body string
		matched    bool
		want       error
	}{
		{"change", "[" + other + "," + changed + "]", true, nil},
		{"no change", "[]", false, nil},
		{"unrelated", "[" + other + "]", false, nil},
		{"duplicate", "[" + changed + "," + changed + "]", false, ErrResponse},
		{"malformed", "[" + changed + ",{}]", false, ErrResponse},
		{"wrong shape", changed, false, ErrResponse},
		{"null", "null", false, ErrResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				data, err := io.ReadAll(r.Body)
				if err != nil || r.Method != "POST" || r.RequestURI != "/api/services/climate/set_temperature" ||
					r.Header.Get("Content-Type") != "application/json" || string(data) != `{"entity_id":"climate.heater","temperature":20.5}` {
					t.Error("unexpected service request")
				}
				io.WriteString(w, tc.body)
			})
			got, err := c.SetTemperature(t.Context(), "heater", planned(t, c))
			if calls.Load() != 1 || err != tc.want || (got.Changed != nil) != tc.matched {
				t.Fatalf("%d requests, result %+v, error %v", calls.Load(), got, err)
			}
			if tc.matched && string(got.Changed.Attributes["temperature"]) != "20.50" {
				t.Error("wrong target")
			}
		})
	}
}

func TestServiceBindings(t *testing.T) {
	c := testClient(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected network call") })
	for _, id := range []string{"room", "unknown"} {
		if _, err := c.SetTemperature(t.Context(), id, planned(t, c)); err != ErrDenied {
			t.Errorf("%s: %v", id, err)
		}
	}
	for name, edit := range map[string]func(*thermostat.Plan){
		"no-op":        func(p *thermostat.Plan) { p.Write = nil },
		"rejected":     func(p *thermostat.Plan) { *p = thermostat.Plan{} },
		"read only":    func(p *thermostat.Plan) { p.Write.EntityID = backup },
		"unknown":      func(p *thermostat.Plan) { p.Write.EntityID = "climate.other" },
		"operation":    func(p *thermostat.Plan) { p.Write.Operation = "climate.turn_off" },
		"wrong target": func(p *thermostat.Plan) { p.Write.Temperature = "19" },
		"limits":       func(p *thermostat.Plan) { p.Approval.Limits.Min = "15" },
		"grid":         func(p *thermostat.Plan) { p.Approval.Range.Precision = "0" },
	} {
		p := planned(t, c)
		edit(&p)
		if _, err := c.SetTemperature(t.Context(), "heater", p); err != ErrDenied {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, n := range []json.Number{"", "NaN", "1e999", "20.25", "16", "24", "10000000000000000"} {
		p := planned(t, c)
		p.Target, p.Write.Temperature = n, n
		if _, err := c.SetTemperature(t.Context(), "heater", p); err != ErrDenied {
			t.Errorf("%s: %v", n, err)
		}
	}
}
