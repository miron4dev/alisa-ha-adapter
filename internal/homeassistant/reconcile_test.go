package homeassistant

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

func TestManualChangeAfterUnappliedWrite(t *testing.T) {
	var posts atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Error("unexpected read")
			return
		}
		switch posts.Add(1) {
		case 1:
			w.WriteHeader(504)
		case 2, 3:
			io.WriteString(w, `[{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":21.5}}]`)
		default:
			t.Error("unexpected write")
		}
	})
	p, basis := planned(t, c)
	if got, err := c.ExecuteTemperature(t.Context(), "heater", p, basis); got != Uncertain || err != ErrStatus {
		t.Fatal(got, err)
	}
	d, _ := c.registry.Lookup("heater")
	absolute := thermostat.Request{Capability: delta.Capability, Instance: delta.Instance, Value: []byte("21.5")}
	second, err := thermostat.Prepare(d, p.Approval, c.Thermostat(basis, heater, "°C"), absolute)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.ExecuteTemperature(t.Context(), "heater", second, basis); got != ServiceChange || err != nil {
		t.Fatal(got, err)
	}
	publishTarget(t, c, "21.5")
	publishTarget(t, c, "20.5")
	current := c.Snapshot()
	next, err := c.PrepareTemperature(t.Context(), "heater", p.Approval, current, "°C", delta)
	if err != nil || next.Target != "21.5" {
		t.Errorf("relative target %q, %v", next.Target, err)
	}
	next, err = c.PrepareTemperature(t.Context(), "heater", p.Approval, current, "°C", absolute)
	if err != nil || next.NoOp() {
		t.Fatalf("absolute command skipped: %v, %v", next.NoOp(), err)
	}
	if got, err := c.ExecuteTemperature(t.Context(), "heater", next, current); err != nil || got != ServiceChange || posts.Load() != 3 {
		t.Fatal(got, err, posts.Load())
	}
}

func TestContradictoryREST(t *testing.T) {
	for name, body := range map[string]string{
		"mode":     `{"entity_id":"climate.heater","state":"cool","attributes":{"temperature":20.5}}`,
		"bounds":   `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":20.5,"max_temp":20}}`,
		"features": `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":20.5,"supported_features":0}}`,
		"grid":     `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":20.5,"target_temp_step":1}}`,
	} {
		for _, stage := range []int32{1, 2} {
			t.Run(fmt.Sprintf("%s/response=%d", name, stage), func(t *testing.T) {
				var calls atomic.Int32
				c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
					if calls.Add(1) > stage {
						t.Error("unexpected extra request")
						return
					}
					if r.Method == "POST" {
						if stage == 1 {
							io.WriteString(w, "["+body+"]")
						} else {
							io.WriteString(w, "[]")
						}
						return
					}
					io.WriteString(w, body)
				})
				p, basis := planned(t, c)
				got, err := c.ExecuteTemperature(t.Context(), "heater", p, basis)
				if got != Uncertain || err == nil || calls.Load() != stage || c.Thermostat(basis, heater, "°C").Confirmed {
					t.Fatalf("contradictory evidence: %v, %v", got, err)
				}
			})
		}
	}
}

func TestStreamMatchBeforeContradictoryPOST(t *testing.T) {
	for name, denied := range map[string]string{
		"off":      `{"entity_id":"climate.heater","state":"off","attributes":{"temperature":20.5}}`,
		"features": `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":20.5,"supported_features":0}}`,
	} {
		t.Run(name, func(t *testing.T) {
			var posts, reads atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == "POST" && posts.Add(1) == 1:
					io.WriteString(w, "["+denied+"]")
				case r.Method == "GET" && r.RequestURI == "/api/states/climate.heater":
					switch reads.Add(1) {
					case 1:
						io.WriteString(w, denied)
					case 2:
						io.WriteString(w, matching) // target alone cannot restore eligibility
					default:
						io.WriteString(w, `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":19,"supported_features":1,"hvac_modes":["heat"],"min_temp":17,"max_temp":23,"target_temp_step":0.5}}`)
					}
				default:
					t.Error("unexpected request")
				}
			})
			p, basis := planned(t, c)
			// Publish only the target before the client sees the contradictory mode or features.
			ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
				GotFirstResponseByte: func() { publishTarget(t, c, "20.5") },
			})
			if got, err := c.ExecuteTemperature(ctx, "heater", p, basis); got != Uncertain || err != thermostat.ErrMode {
				t.Fatal(got, err)
			}
			current := c.Snapshot()
			next, err := c.PrepareTemperature(t.Context(), "heater", p.Approval, current, "°C", delta)
			if err != thermostat.ErrMode || next.Write != nil || reads.Load() != 1 {
				t.Fatalf("unsafe plan: %+v, error %v, reads %d", next, err, reads.Load())
			}
			publishTarget(t, c, "21")
			current = c.Snapshot()
			if _, err := c.SetTemperature(t.Context(), "heater", p, current); err != thermostat.ErrUnconfirmed {
				t.Fatal("transport accepted an unresolved conflict", err)
			}
			next, err = c.PrepareTemperature(t.Context(), "heater", next.Approval, current, "°C", delta)
			if err == nil || next.Write != nil || reads.Load() != 2 {
				t.Fatalf("partial recovery: %+v, error %v, reads %d", next, err, reads.Load())
			}
			next, err = c.PrepareTemperature(t.Context(), "heater", next.Approval, current, "°C", delta)
			if err != nil || next.Target != "20" || next.Write == nil || reads.Load() != 3 || posts.Load() != 1 {
				t.Fatalf("recovery: %+v, error %v, reads %d, posts %d", next, err, reads.Load(), posts.Load())
			}
		})
	}
}

func TestRecoverUnappliedWrite(t *testing.T) {
	var calls atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) != 1 || r.Method != "POST" {
			t.Error("unexpected request")
		}
		w.WriteHeader(504)
	})
	p, basis := planned(t, c)
	if got, err := c.ExecuteTemperature(t.Context(), "heater", p, basis); got != Uncertain || err != ErrStatus {
		t.Fatal(got, err)
	}
	for _, target := range []string{"21", "22", "19"} {
		publishTarget(t, c, target)
	}
	d, _ := c.registry.Lookup("heater")
	next, err := thermostat.Prepare(d, p.Approval, c.Thermostat(c.Snapshot(), heater, "°C"), delta)
	if err != nil || next.Target != "20" {
		t.Fatal(next.Target, err)
	}
}

func TestBoundedReconciliation(t *testing.T) {
	absolute := thermostat.Request{Capability: delta.Capability, Instance: delta.Instance, Value: []byte("20.5")}
	for _, tc := range []struct {
		name, body string
		want       error
	}{
		{"current target", matching, nil},
		{"missing target", `{"entity_id":"climate.heater","state":"heat","attributes":{}}`, thermostat.ErrUnconfirmed},
		{"conflicting mode", `{"entity_id":"climate.heater","state":"cool","attributes":{"temperature":20.5}}`, thermostat.ErrMode},
		{"malformed", "{", ErrResponse},
		{"newer stream", matching, thermostat.ErrUnavailable},
		{"stalled", "", context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch calls.Add(1) {
				case 1:
					if r.Method != "POST" {
						t.Error("missing service request")
					}
					w.WriteHeader(504)
				case 2:
					if r.Method != "GET" || r.RequestURI != "/api/states/climate.heater" {
						t.Error("unexpected read or retry")
					}
					if tc.name == "stalled" {
						select {
						case <-r.Context().Done():
						case <-time.After(2 * time.Second):
							t.Error("read stayed open")
						}
						return
					}
					io.WriteString(w, tc.body)
				default:
					t.Error("unexpected additional request")
				}
			})
			p, basis := planned(t, c)
			if got, err := c.ExecuteTemperature(t.Context(), "heater", p, basis); got != Uncertain || err != ErrStatus {
				t.Fatal(got, err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()
			if tc.name == "newer stream" {
				next, _, err := apply(c.registry, &basis, basis.Generation(), []byte(`{"c":{"climate.heater":{"+":{"a":{"temperature":22}}}}}`))
				if err != nil {
					t.Fatal(err)
				}
				ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
					GotFirstResponseByte: func() { c.stream.publish(&liveSnapshot{Snapshot: *next}) },
				})
			}
			plan, err := c.PrepareTemperature(ctx, "heater", p.Approval, basis, "°C", absolute)
			if err != tc.want || calls.Load() != 2 || plan.Approval != p.Approval || plan.NoOp() != (tc.want == nil) || plan.Write != nil {
				t.Fatalf("plan %v, error %v, calls %d", plan, err, calls.Load())
			}
			switch tc.name {
			case "current target":
				if got, err := c.ExecuteTemperature(ctx, "heater", plan, basis); got != AlreadySatisfied || err != nil {
					t.Fatal(got, err)
				}
				current, _ := c.Snapshot().Entity(heater)
				if string(current.Attributes["temperature"]) != "19" {
					t.Fatal("read changed live state")
				}
			case "newer stream":
				live := c.Thermostat(c.Snapshot(), heater, "°C")
				if !live.Confirmed || !live.ReportsTarget("22") {
					t.Fatal("newer stream lost")
				}
			default:
				if c.Thermostat(basis, heater, "°C").Confirmed {
					t.Fatal("failed read cleared uncertainty")
				}
			}
		})
	}
}

func TestReconciliationBeforeDelayedReport(t *testing.T) {
	const nineteen = `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":19}}`
	var calls atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			io.WriteString(w, "["+matching+"]")
		case 2:
			w.WriteHeader(504)
		case 3, 4:
			if r.Method != "GET" || r.RequestURI != "/api/states/climate.heater" {
				t.Error("unexpected write or read")
			}
			io.WriteString(w, nineteen)
		default:
			t.Error("unexpected request")
		}
	})
	p, basis := planned(t, c)
	if _, err := c.ExecuteTemperature(t.Context(), "heater", p, basis); err != nil {
		t.Fatal(err)
	}
	back := thermostat.Request{Capability: delta.Capability, Instance: delta.Instance, Value: []byte("19")}
	q, err := c.PrepareTemperature(t.Context(), "heater", p.Approval, basis, "°C", back)
	if err != nil || q.NoOp() {
		t.Fatal(q, err)
	}
	if got, err := c.ExecuteTemperature(t.Context(), "heater", q, basis); got != Uncertain || err != ErrStatus {
		t.Fatal(got, err)
	}
	for i := range 2 {
		if i == 1 {
			publishTarget(t, c, "20.5")
		}
		next, err := c.PrepareTemperature(t.Context(), "heater", p.Approval, c.Snapshot(), "°C", delta)
		if err != nil || next.Target != "20" || calls.Load() != int32(3+i) {
			t.Fatalf("step %d: target %q, error %v, requests %d", i, next.Target, err, calls.Load())
		}
	}
}

func TestReconciliationRepeatsEarlierWrite(t *testing.T) {
	var posts, reads atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			reads.Add(1)
			io.WriteString(w, matching)
			return
		}
		switch posts.Add(1) {
		case 1:
			io.WriteString(w, "["+matching+"]")
		case 2:
			w.WriteHeader(504)
		default:
			t.Error("unexpected retry")
		}
	})
	p, basis := planned(t, c)
	if got, err := c.ExecuteTemperature(t.Context(), "heater", p, basis); got != ServiceChange || err != nil {
		t.Fatal(got, err)
	}
	second, err := c.PrepareTemperature(t.Context(), "heater", p.Approval, basis, "°C", delta)
	if err != nil || second.Target != "21.5" {
		t.Fatal(second, err)
	}
	if got, err := c.ExecuteTemperature(t.Context(), "heater", second, basis); got != Uncertain || err != ErrStatus {
		t.Fatal(got, err)
	}
	for i := range 3 {
		if i > 0 {
			// The first report can belong to the first write, even though
			// it also agrees with the reconciliation GET.
			publishTarget(t, c, "20.5")
			if i == 1 {
				publishTarget(t, c, "21.5")
			}
		}
		next, err := c.PrepareTemperature(t.Context(), "heater", p.Approval, c.Snapshot(), "°C", delta)
		if err != nil || next.Target != "21.5" || reads.Load() != int32(i+1) || posts.Load() != 2 {
			t.Fatalf("step %d: target %q, error %v, GETs %d, POSTs %d", i, next.Target, err, reads.Load(), posts.Load())
		}
	}
}
