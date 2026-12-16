package homeassistant

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

const matching = `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":20.50}}`
const mismatch = `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":20.500000000000001,"current_temperature":20.5}}`

func TestConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name, post, get string
		want            Confirmation
		err             error
	}{
		{"returned", "[" + matching + "]", "", ServiceChange, nil},
		{"empty", "[]", matching, Readback, nil},
		{"unrelated", `[{"entity_id":"climate.other","state":"heat","attributes":{"temperature":20.5}}]`, matching, Readback, nil},
		{"mismatch", "[" + mismatch + "]", mismatch, Uncertain, thermostat.ErrUnconfirmed},
		{"other entity", "[]", `{"entity_id":"climate.other","state":"heat","attributes":{"temperature":20.5}}`, Uncertain, ErrResponse},
		{"broken POST", "[" + matching + ",", "", Uncertain, ErrResponse},
		{"broken GET", "[]", "{", Uncertain, ErrResponse},
		{"duplicate", "[" + matching + "," + matching + "]", "", Uncertain, ErrResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch calls.Add(1) {
				case 1:
					body, err := io.ReadAll(r.Body)
					if err != nil || r.Method != "POST" || r.RequestURI != "/api/services/climate/set_temperature" ||
						string(body) != `{"entity_id":"climate.heater","temperature":20.5}` || r.Header.Get("Content-Type") != "application/json" {
						t.Error("unexpected service call")
					}
					io.WriteString(w, tc.post)
				case 2:
					if r.Method != "GET" || r.RequestURI != "/api/states/climate.heater" {
						t.Error("unexpected readback")
					}
					io.WriteString(w, tc.get)
				default:
					t.Error("extra request")
				}
			})
			p, basis := planned(t, c)
			got, err := c.ExecuteTemperature(t.Context(), "heater", p, basis)
			if got != tc.want || err != tc.err || (calls.Load() == 1) != (tc.get == "") {
				t.Fatalf("outcome %v, error %v, calls %d", got, err, calls.Load())
			}
			raw, _ := c.Snapshot().Entity(heater)
			if string(raw.Attributes["temperature"]) != "19" {
				t.Fatal("REST modified live snapshot")
			}
			d, _ := c.registry.Lookup("heater")
			next, err := thermostat.Prepare(d, p.Approval, c.Thermostat(basis, heater, "°C"), delta)
			if tc.err != nil && err != thermostat.ErrUnconfirmed || tc.err == nil && (err != nil || next.Target != "21.5") {
				t.Fatalf("next relative target = %v, %v", next.Target, err)
			}
		})
	}
}

var delta = thermostat.Request{Capability: "devices.capabilities.range", Instance: "temperature", Value: []byte("1"), Relative: []byte("true")}

func TestConfirmationNoDispatch(t *testing.T) {
	c := testClient(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") })
	p, basis := planned(t, c)
	d, _ := c.registry.Lookup("heater")
	noop, err := thermostat.Prepare(d, p.Approval, c.Thermostat(basis, heater, "°C"), thermostat.Request{
		Capability: delta.Capability, Instance: delta.Instance, Value: []byte("19.0"),
	})
	if err != nil || !noop.NoOp() {
		t.Fatal("expected a no-op", err)
	}
	if got, err := c.ExecuteTemperature(t.Context(), "heater", noop, basis); got != AlreadySatisfied || err != nil {
		t.Fatal(got, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := c.ExecuteTemperature(ctx, "heater", p, basis); got != Rejected || err != context.Canceled {
		t.Fatal(got, err)
	}
	p.Write = nil
	for _, tc := range []struct {
		id   string
		plan thermostat.Plan
	}{
		{"heater", p}, {"heater", thermostat.Plan{}}, {"room", noop}, {"unknown", noop},
	} {
		if got, err := c.ExecuteTemperature(t.Context(), tc.id, tc.plan, basis); got != Rejected || err == nil {
			t.Fatal("invalid plan accepted", tc.id, got, err)
		}
	}
	c.stream.publish(nil)
	if got, err := c.ExecuteTemperature(t.Context(), "heater", noop, basis); got != Rejected || err != thermostat.ErrUnavailable {
		t.Fatal("stale no-op accepted", got, err)
	}
}

func TestConfirmationFaults(t *testing.T) {
	for _, tc := range []struct {
		code int
		want Confirmation
		err  error
	}{
		{0, Uncertain, ErrTransport},
		{301, Uncertain, ErrRedirect}, {302, Uncertain, ErrRedirect}, {303, Uncertain, ErrRedirect},
		{307, Uncertain, ErrRedirect}, {308, Uncertain, ErrRedirect},
		{401, Rejected, ErrUnauthorized}, {403, Rejected, ErrForbidden}, {404, Rejected, ErrStatus},
		{408, Uncertain, ErrStatus}, {499, Uncertain, ErrStatus},
		{500, Uncertain, ErrStatus}, {503, Uncertain, ErrStatus},
	} {
		t.Run(fmt.Sprint(tc.code), func(t *testing.T) {
			var calls atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) != 1 || r.Method != "POST" {
					t.Error("unexpected extra request")
					return
				}
				io.Copy(io.Discard, r.Body)
				if tc.code == 0 {
					panic(http.ErrAbortHandler)
				}
				w.Header().Set("Location", "/redirect")
				w.WriteHeader(tc.code)
				io.WriteString(w, "["+matching+"]")
			})
			p, basis := planned(t, c)
			got, err := c.ExecuteTemperature(t.Context(), "heater", p, basis)
			if got != tc.want || err != tc.err || calls.Load() != 1 || c.Thermostat(basis, heater, "°C").Confirmed != (tc.want == Rejected) {
				t.Fatalf("outcome %v, error %v, calls %d", got, err, calls.Load())
			}
		})
	}
}

// Hold the initial observer until the REST handler reaches a chosen point.
// This orders real WebSocket publications without sleep-based races.
func TestConfirmationStream(t *testing.T) {
	for _, tc := range []struct {
		name, target      string
		duringGet, denied bool
		want              Confirmation
		err               error
	}{
		{"before acceptance", "20.5", false, false, StreamChange, nil},
		{"denied despite match", "20.5", false, true, Rejected, ErrForbidden},
		{"newer than returned state", "22", false, false, Uncertain, thermostat.ErrUnconfirmed},
		{"during stalled readback", "20.5", true, false, StreamChange, nil},
		{"newer than readback", "22", true, false, Uncertain, thermostat.ErrUnconfirmed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			start := make(chan Snapshot, 1)
			release, published := make(chan struct{}), make(chan struct{})
			var posts, gets atomic.Int32
			server := simulator.New(token, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "POST" {
					if posts.Add(1) != 1 {
						t.Error("repeated write")
						return
					}
					if tc.duringGet {
						io.WriteString(w, "[]")
						return
					}
				} else if gets.Add(1) != 1 || !tc.duringGet {
					t.Error("unexpected readback")
					return
				}
				close(release)
				select {
				case <-published:
				case <-ctx.Done():
					return
				}
				switch {
				case tc.denied:
					w.WriteHeader(http.StatusForbidden)
				case !tc.duringGet:
					io.WriteString(w, "["+matching+"]")
				case tc.want == StreamChange:
					select {
					case <-r.Context().Done():
					case <-time.After(2 * time.Second):
						t.Error("stalled readback was not canceled")
					}
				default:
					io.WriteString(w, matching)
				}
			}))
			server.Reset([]simulator.Session{{Frames: []simulator.Frame{
				simulator.ThermostatSnapshot(heater, 19),
				{Event: []byte(`{"c":{"climate.heater":{"+":{"a":{"temperature":` + tc.target + `}}}}}`)},
			}}})
			c := testClient(t, server.ServeHTTP)
			done := make(chan error, 1)
			go func() {
				first := true
				done <- c.RunStream(ctx, func(u StreamUpdate) {
					if u.Fault != nil {
						t.Error(u.Fault)
						cancel()
						return
					}
					if first {
						first = false
						start <- u.Snapshot
						select {
						case <-release:
						case <-ctx.Done():
						}
					} else {
						close(published)
					}
				})
			}()
			defer func() { cancel(); <-done }()
			var basis Snapshot
			select {
			case basis = <-start:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			d, _ := c.registry.Lookup("heater")
			p, err := thermostat.Prepare(d, thermostat.Approval{}, c.Thermostat(basis, heater, "°C"), thermostat.Request{
				Capability: delta.Capability, Instance: delta.Instance, Value: []byte("20.5"),
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.ExecuteTemperature(ctx, "heater", p, basis)
			current := c.Thermostat(c.Snapshot(), heater, "°C")
			if got != tc.want || err != tc.err || posts.Load() != 1 || (gets.Load() == 1) != tc.duringGet ||
				!current.Confirmed || string(current.Attributes["temperature"]) != tc.target {
				t.Fatalf("outcome %v, error %v, posts %d, gets %d", got, err, posts.Load(), gets.Load())
			}
		})
	}
}

func TestConfirmationDeadline(t *testing.T) {
	for _, stage := range []string{"post", "readback", "cancel"} {
		t.Run(stage, func(t *testing.T) {
			var calls atomic.Int32
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if n > 2 || n == 1 && r.Method != "POST" || n == 2 && r.Method != "GET" {
					t.Error("unexpected request")
					return
				}
				io.Copy(io.Discard, r.Body)
				if stage == "readback" && n == 1 {
					time.Sleep(500 * time.Millisecond)
					io.WriteString(w, "[]")
					return
				}
				if stage == "cancel" {
					cancel()
				}
				select {
				case <-r.Context().Done():
				case <-time.After(3 * time.Second):
					t.Error("stalled request was not canceled")
				}
			})
			p, basis := planned(t, c)
			want, count := context.DeadlineExceeded, int32(1)
			limit := 1800 * time.Millisecond
			switch stage {
			case "post":
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 300*time.Millisecond)
				defer stop()
				limit = time.Second
			case "cancel":
				want = context.Canceled
			case "readback":
				count = 2
			}
			start := time.Now()
			got, err := c.ExecuteTemperature(ctx, "heater", p, basis)
			elapsed := time.Since(start)
			if got != Uncertain || err != want || calls.Load() != count || elapsed > limit ||
				stage == "readback" && elapsed < 1400*time.Millisecond {
				t.Fatalf("outcome %v, error %v, calls %d in %v", got, err, calls.Load(), elapsed)
			}
			d, _ := c.registry.Lookup("heater")
			checkDelta := func(want error) {
				t.Helper()
				next, err := thermostat.Prepare(d, p.Approval, c.Thermostat(c.Snapshot(), heater, "°C"), delta)
				if err != want || err == nil && next.Target != "21.5" {
					t.Fatalf("relative plan %v, %v", next.Target, err)
				}
			}
			checkDelta(thermostat.ErrUnconfirmed)
			for _, patch := range []string{`"current_temperature":20.5`, `"temperature":20.5`} {
				before := c.Snapshot()
				next, _, err := apply(c.registry, &before, before.Generation(), []byte(`{"c":{"climate.heater":{"+":{"a":{`+patch+`}}}}}`))
				if err != nil {
					t.Fatal(err)
				}
				c.stream.publish(&liveSnapshot{Snapshot: *next})
				if patch == `"current_temperature":20.5` {
					checkDelta(thermostat.ErrUnconfirmed)
				} else {
					checkDelta(nil)
				}
			}
			if calls.Load() != count {
				t.Fatal("late target retried the write")
			}
		})
	}
}

func TestConfirmationExpiredBeforeReadback(t *testing.T) {
	var calls atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) != 1 || r.Method != "POST" {
			t.Error("readback after expiry")
		}
		io.WriteString(w, "[]")
	})
	p, basis := planned(t, c)
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	result, err := c.SetTemperature(ctx, "heater", p, basis)
	if err != nil {
		t.Fatal(err)
	}
	<-ctx.Done()
	got, err := c.confirm(ctx, basis, heater, p, result.Changed, &targetWrite{target: p.Target})
	if got != Uncertain || err != context.DeadlineExceeded || calls.Load() != 1 {
		t.Fatal(got, err, calls.Load())
	}
}

func TestConfirmationInvalidation(t *testing.T) {
	for _, tc := range []struct {
		name, event string
		want        error
	}{
		{"disconnect", "", thermostat.ErrUnavailable},
		{"removed", `{"r":["climate.heater"]}`, thermostat.ErrUnavailable},
		{"off", `{"c":{"climate.heater":{"+":{"s":"off"}}}}`, thermostat.ErrUnavailable},
		{"dual target", `{"c":{"climate.heater":{"+":{"a":{"target_temp_low":18}}}}}`, thermostat.ErrMode},
		{"dual target with match", `{"c":{"climate.heater":{"+":{"a":{"target_temp_high":22,"temperature":20.5}}}}}`, thermostat.ErrMode},
		{"unit changed", `{"c":{"climate.heater":{"+":{"a":{"temperature_unit":"°F"}}}}}`, thermostat.ErrMetadata},
		{"feature removed", `{"c":{"climate.heater":{"+":{"a":{"supported_features":0}}}}}`, thermostat.ErrMode},
		{"narrower range", `{"c":{"climate.heater":{"+":{"a":{"max_temp":20}}}}}`, thermostat.ErrUnconfirmed},
		{"coarser grid", `{"c":{"climate.heater":{"+":{"a":{"target_temp_step":1}}}}}`, thermostat.ErrUnconfirmed},
		{"lost target", `{"c":{"climate.heater":{"-":{"a":["temperature"]}}}}`, thermostat.ErrUnconfirmed},
	} {
		for _, stage := range []int32{1, 2} {
			t.Run(fmt.Sprintf("%s/response=%d", tc.name, stage), func(t *testing.T) {
				var calls atomic.Int32
				c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
					n := calls.Add(1)
					if n == 1 && stage == 2 && r.Method == "POST" {
						io.WriteString(w, "[]")
						return
					}
					if n == 2 && stage == 2 && r.Method == "GET" {
						io.WriteString(w, matching)
						return
					}
					if n != 1 || r.Method != "POST" {
						t.Error("unexpected request")
						return
					}
					io.WriteString(w, "["+matching+"]")
				})
				p, basis := planned(t, c)
				var replacement *liveSnapshot
				if tc.event != "" {
					next, _, err := apply(c.registry, &basis, basis.Generation(), []byte(tc.event))
					if err != nil {
						t.Fatal(err)
					}
					replacement = &liveSnapshot{Snapshot: *next}
				}
				var responses atomic.Int32
				ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
					GotFirstResponseByte: func() {
						if responses.Add(1) == stage {
							c.stream.publish(replacement)
						}
					},
				})
				got, err := c.ExecuteTemperature(ctx, "heater", p, basis)
				if got != Uncertain || !errors.Is(err, tc.want) || calls.Load() != stage {
					t.Fatal(got, err, calls.Load())
				}
			})
		}
	}
}

func publishTarget(t *testing.T, c *Client, target string) {
	t.Helper()
	before := c.Snapshot()
	event := `{"c":{"climate.heater":{"+":{"a":{"temperature":` + target + `}}}}}`
	next, _, err := apply(c.registry, &before, before.Generation(), []byte(event))
	if err != nil {
		t.Fatal(err)
	}
	c.stream.publish(&liveSnapshot{Snapshot: *next})
}

func TestDelayedTarget(t *testing.T) {
	for _, uncertain := range []bool{false, true} {
		t.Run(fmt.Sprintf("uncertain=%t", uncertain), func(t *testing.T) {
			var calls atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch calls.Add(1) {
				case 1:
					io.WriteString(w, "["+matching+"]")
				case 2:
					if uncertain {
						panic(http.ErrAbortHandler)
					}
					io.WriteString(w, `[{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":21.5}}]`)
				case 3:
					if r.Method != "GET" || r.RequestURI != "/api/states/climate.heater" {
						t.Error("expected reconciliation without another write")
					}
					// Equivalent decimal spellings must preserve ordering.
					io.WriteString(w, `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":21.50}}`)
				default:
					t.Error("unexpected request")
				}
			})
			p, basis := planned(t, c)
			d, _ := c.registry.Lookup("heater")
			nextDelta := func() (thermostat.Plan, error) {
				return thermostat.Prepare(d, p.Approval, c.Thermostat(c.Snapshot(), heater, "°C"), delta)
			}
			if got, err := c.ExecuteTemperature(t.Context(), "heater", p, basis); got != ServiceChange || err != nil {
				t.Fatal(got, err)
			}
			second, err := nextDelta()
			if err != nil || second.Target != "21.5" {
				t.Fatal(second.Target, err)
			}
			got, err := c.ExecuteTemperature(t.Context(), "heater", second, basis)
			if uncertain && (got != Uncertain || err != ErrTransport) || !uncertain && (got != ServiceChange || err != nil) {
				t.Fatal(got, err)
			}
			publishTarget(t, c, "20.500")
			if next, err := nextDelta(); err != thermostat.ErrUnconfirmed {
				t.Fatalf("used ambiguous target %q, error %v", next.Target, err)
			}
			next, err := c.PrepareTemperature(t.Context(), "heater", p.Approval, c.Snapshot(), "°C", delta)
			if err != nil || next.Target != "22.5" || calls.Load() != 3 {
				t.Fatalf("reconciled target %q, error %v, calls %d", next.Target, err, calls.Load())
			}
			if view := c.Thermostat(c.Snapshot(), heater, "°C"); next.Recheck(d, view) != nil {
				t.Fatal("fresh target missing from dispatch recheck")
			}
			publishTarget(t, c, "21.5")
			if next, err := nextDelta(); err != nil || next.Target != "22.5" {
				t.Fatalf("after latest echo: target %q, error %v", next.Target, err)
			}
		})
	}
}
