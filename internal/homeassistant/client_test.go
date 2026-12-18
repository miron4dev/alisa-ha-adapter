package homeassistant

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
)

const (
	token  = "synthetic-ha-marker"
	sensor = "sensor.room"
	heater = "climate.heater"
	backup = "climate.backup"
)

func bindings(t *testing.T) *device.Registry {
	t.Helper()
	r, err := device.Compile([]config.Device{
		{ID: "room", Name: "Room", Room: "Studio", Type: config.ClimateSensor,
			Properties: map[string]config.Reading{
				"temperature": {Primary: config.Selector{Entity: sensor}, Fallback: &config.Selector{Entity: backup, Attribute: "current_temperature"}},
			}},
		{ID: "heater", Name: "Heater", Room: "Studio", Type: config.Thermostat, Entity: heater, Min: "16", Max: "24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func testClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := "Bearer " + token
		if r.URL.Path == "/api/websocket" {
			want = ""
		}
		if r.Header.Get("Authorization") != want {
			t.Error("wrong credential")
		}
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	c, err := New(config.HomeAssistant{URL: server.URL, Token: token, Roots: roots}, bindings(t))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTemperatureUnit(t *testing.T) {
	for _, tc := range []struct {
		status     int
		body, want string
		err        error
	}{
		{200, `{"location_name":"private","unit_system":{"temperature":"°C","length":"km"}}`, "°C", nil},
		{200, `{"unit_system":{"temperature":"°F"}}`, "°F", nil},
		{200, `{"temperature":"°C"}`, "", ErrResponse},
		{200, `{"unit_system":{"temperature":null}}`, "", ErrResponse},
		{200, `{"unit_system":{"temperature":"°C","temperature":"°F"}}`, "", ErrResponse},
		{401, "private", "", ErrUnauthorized},
		{404, "private", "", ErrStatus},
	} {
		c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.RequestURI != "/api/config" {
				t.Error("unexpected configuration request")
			}
			w.WriteHeader(tc.status)
			io.WriteString(w, tc.body)
		})
		if got, err := c.TemperatureUnit(t.Context()); got != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("unit = %q, %v, want %q, %v", got, err, tc.want, tc.err)
		}
	}
}

func TestRead(t *testing.T) {
	for _, tc := range []struct{ name, state, unit string }{
		{"valid", "21.5", "°C"}, {"unavailable", "unavailable", "°C"}, {"incompatible", "70", "°F"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.RequestURI != "/api/states/sensor.room" {
					t.Error("wrong read")
				}
				fmt.Fprintf(w, `{"entity_id":"sensor.room","state":%q,"attributes":{"unit_of_measurement":%q,"value":20.500},"context":{}}`, tc.state, tc.unit)
			})
			s, err := c.Read(t.Context(), sensor)
			if err != nil || s.State != tc.state || string(s.Attributes["unit_of_measurement"]) != fmt.Sprintf("%q", tc.unit) || string(s.Attributes["value"]) != "20.500" {
				t.Fatalf("read = %+v, %v", s, err)
			}
		})
	}
}

func TestReadBindings(t *testing.T) {
	var count atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		io.WriteString(w, `{"entity_id":"climate.backup","state":"off","attributes":{}}`)
	})
	for _, id := range []string{"", "sensor.other", "../states", sensor + "/..", heater + "?all"} {
		if _, err := c.Read(t.Context(), id); !errors.Is(err, ErrDenied) {
			t.Errorf("%q: %v", id, err)
		}
	}
	if _, err := c.Read(t.Context(), backup); err != nil || count.Load() != 1 {
		t.Fatalf("fallback read: %v, %d calls", err, count.Load())
	}
	if strings.Contains(fmt.Sprintf("%+v %#v %s", c, c, c.LogValue().String()), token) {
		t.Error("client exposes token")
	}
}

func TestInvalidConfig(t *testing.T) {
	r := bindings(t)
	for _, ha := range []config.HomeAssistant{
		{URL: "https://ha.test"},
		{URL: "https://ha.test", Token: "bad\r\ntoken"},
		{URL: "http://ha.test", Token: token},
		{URL: "https://user@ha.test", Token: token},
		{URL: "https://ha.test/path", Token: token},
		{URL: "https://ha.test", Token: token, CAFile: "missing"},
	} {
		if _, err := New(ha, r); !errors.Is(err, ErrConfig) {
			t.Errorf("bad configuration: %v", err)
		}
	}
	if _, err := device.Compile([]config.Device{{ID: "heater", Name: "Heater", Room: "Studio", Type: config.Thermostat, Entity: heater + "/../", Min: "16", Max: "24"}}); err == nil {
		t.Fatal("device.Compile accepted invalid entity id")
	}
	for _, registry := range []*device.Registry{nil, {}} {
		if _, err := New(config.HomeAssistant{URL: "https://ha.test", Token: token}, registry); !errors.Is(err, ErrConfig) {
			t.Errorf("bad registry: %v", err)
		}
	}
}

func TestReadResponse(t *testing.T) {
	const valid = `{"entity_id":"sensor.room","state":"19","attributes":{}}`
	full := valid + strings.Repeat(" ", maxResponse-len(valid))
	for _, tc := range []struct {
		name, body string
		want       error
	}{
		{"wrong entity", strings.Replace(valid, sensor, heater, 1), ErrResponse},
		{"missing state", `{"entity_id":"sensor.room","attributes":{}}`, ErrResponse},
		{"null attributes", `{"entity_id":"sensor.room","state":"19","attributes":null}`, ErrResponse},
		{"duplicate", `{"entity_id":"sensor.room","state":"19","state":"20","attributes":{}}`, ErrResponse},
		{"trailing", valid + " null", ErrResponse},
		{"limit", full, nil},
		{"oversize", full + " ", ErrTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testClient(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, tc.body) })
			if _, err := c.Read(t.Context(), sensor); !errors.Is(err, tc.want) {
				t.Errorf("read: %v, want %v", err, tc.want)
			}
		})
	}
}
