package homeassistant

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

// Seed the REST-only tests with the exact entity used for planning.
func planned(t *testing.T, c *Client) (thermostat.Plan, Snapshot) {
	t.Helper()
	d, err := c.registry.Lookup("heater")
	if err != nil {
		t.Fatal(err)
	}
	s := thermostat.Snapshot{Current: true, Confirmed: true, Unit: "°C", State: "heat", Attributes: map[string]json.RawMessage{
		"min_temp": []byte("17"), "max_temp": []byte("23"), "target_temp_step": []byte("0.5"),
		"temperature": []byte("19"), "supported_features": []byte("1"),
		"hvac_modes": []byte(`["heat"]`),
	}}
	p, err := thermostat.Prepare(d, thermostat.Approval{}, s, thermostat.Request{
		Capability: "devices.capabilities.range", Instance: "temperature", Value: []byte("20.25"),
	})
	if err != nil || p.Write == nil {
		t.Fatalf("plan failed: %v", err)
	}
	basis := Snapshot{generation: 1, entities: map[string]*climate.Entity{
		heater: {State: s.State, Attributes: s.Attributes},
	}}
	c.stream.publish(&liveSnapshot{Snapshot: basis})
	return p, basis
}

func TestServiceInvalidatedBeforeHTTPWrite(t *testing.T) {
	for name, patch := range map[string]string{
		"off":        `{"s":"off"}`,
		"narrowed":   `{"a":{"max_temp":20}}`,
		"disconnect": "",
	} {
		t.Run(name, func(t *testing.T) {
			var posts atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				posts.Add(1)
				io.WriteString(w, "[]")
			})
			plan, basis := planned(t, c)
			var next *liveSnapshot
			if patch != "" {
				data := `{"c":{"climate.heater":{"+":` + patch + `}}}`
				updated, _, err := apply(c.registry, &basis, basis.Generation(), []byte(data))
				if err != nil {
					t.Fatal(err)
				}
				next = &liveSnapshot{Snapshot: *updated}
			}
			// Pause after TLS setup, before net/http writes the request.
			trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
				c.stream.publish(next)
			}}
			ctx := httptrace.WithClientTrace(t.Context(), trace)
			_, err := c.setTemperature(ctx, "heater", plan, basis, allowWrite, nil)
			if c.Current(basis, heater) || !errors.Is(err, thermostat.ErrUnavailable) || posts.Load() != 0 {
				t.Fatalf("current=%v error=%v posts=%d", c.Current(basis, heater), err, posts.Load())
			}
		})
	}
	t.Run("preWire_rejects_after_TLS", func(t *testing.T) {
		var posts atomic.Int32
		c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			posts.Add(1)
			io.WriteString(w, "[]")
		})
		plan, basis := planned(t, c)
		var reject atomic.Bool
		trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
			reject.Store(true)
		}}
		ctx := httptrace.WithClientTrace(t.Context(), trace)
		_, err := c.setTemperature(ctx, "heater", plan, basis, allowWrite, func() error {
			if reject.Load() {
				return thermostat.ErrMetadata
			}
			return nil
		})
		if !errors.Is(err, thermostat.ErrMetadata) || posts.Load() != 0 {
			t.Fatalf("error=%v posts=%d", err, posts.Load())
		}
	})
}

func TestServiceCanceledDuringFinalCheck(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("canceled POST reached HA")
	})
	plan, basis := planned(t, c)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var connected atomic.Bool
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
		connected.Store(true)
	}}
	result, err := c.setTemperature(httptrace.WithClientTrace(ctx, trace), "heater", plan, basis, allowWrite, func() error {
		if connected.Load() {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) || result.handedOff {
		t.Fatalf("error=%v handedOff=%v", err, result.handedOff)
	}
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
			p, basis := planned(t, c)
			got, err := c.setTemperature(t.Context(), "heater", p, basis, allowWrite, nil)
			if calls.Load() != 1 || !errors.Is(err, tc.want) || (got.Changed != nil) != tc.matched {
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
		p, basis := planned(t, c)
		if _, err := c.setTemperature(t.Context(), id, p, basis, allowWrite, nil); !errors.Is(err, ErrDenied) {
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
		p, basis := planned(t, c)
		edit(&p)
		if _, err := c.setTemperature(t.Context(), "heater", p, basis, allowWrite, nil); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, n := range []json.Number{"", "NaN", "1e999", "20.25", "16", "24", "10000000000000000"} {
		p, basis := planned(t, c)
		p.Target, p.Write.Temperature = n, n
		if _, err := c.setTemperature(t.Context(), "heater", p, basis, allowWrite, nil); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: %v", n, err)
		}
	}
}

func allowWrite(_ context.Context, check func() error) error { return check() }

func TestAuthorizationAfterTLS(t *testing.T) {
	cfg := &config.Config{StateDir: t.TempDir(), InstallationDir: t.TempDir()}
	for _, dir := range []string{cfg.StateDir, cfg.InstallationDir} {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := storage.Init(cfg); err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	access := strings.Repeat("x", 43)
	binding := storage.Digest{1}
	if err := store.Update(t.Context(), func(d *storage.Data) error {
		d.Grant = &storage.Grant{Binding: binding, Generation: storage.Digest{2}, Access: sha256.Sum256([]byte(access)),
			Refresh: storage.Digest{3}, ConsumedCode: storage.Digest{4},
			AccessExpires: time.Now().Unix() + 100, RefreshExpires: time.Now().Unix() + 200}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	grants := oauth.NewService(oauth.NewPairing("test", binding), cfg.Yandex, store)
	c := testClient(t, func(http.ResponseWriter, *http.Request) { t.Error("unauthorized POST reached HA") })
	plan, basis := planned(t, c)
	r := httptest.NewRequest("POST", "/v1.0/user/devices/action", nil)
	r.Header.Set("Authorization", "Bearer "+access)
	var denied atomic.Bool
	grants.User(func(_ http.ResponseWriter, r *http.Request, id oauth.Identity) {
		trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
			if err := grants.RevokeLocal(t.Context()); err != nil {
				t.Error(err)
			}
		}}
		// Isolate final authorization from the independent cancellation path.
		ctx := httptrace.WithClientTrace(t.Context(), trace)
		authorize := func(ctx context.Context, check func() error) error {
			err := grants.Dispatch(ctx, id, check)
			if errors.Is(err, oauth.ErrDenied) {
				denied.Store(true)
				return ErrDenied
			}
			return err
		}
		res, err := c.setTemperature(ctx, "heater", plan, basis, authorize, nil)
		if !errors.Is(err, ErrDenied) || res.handedOff || r.Context().Err() == nil {
			t.Fatal("revocation missed the wire boundary")
		}
	})(httptest.NewRecorder(), r)
	if !denied.Load() {
		t.Fatal("missing final authorization")
	}
}
