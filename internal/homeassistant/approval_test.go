package homeassistant

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

func TestConfirmationRetainsNarrowerRange(t *testing.T) {
	const narrowed = `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":20.5,"max_temp":21}}`
	for _, readback := range []bool{false, true} {
		t.Run(fmt.Sprintf("readback=%t", readback), func(t *testing.T) {
			var posts atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" && readback {
					io.WriteString(w, narrowed)
					return
				}
				switch posts.Add(1) {
				case 1:
					if readback {
						io.WriteString(w, "[]")
					} else {
						io.WriteString(w, "["+narrowed+"]")
					}
				case 2:
					data, err := io.ReadAll(r.Body)
					if err != nil || string(data) != `{"entity_id":"climate.heater","temperature":21}` {
						t.Errorf("unsafe dispatch: %s (%v)", data, err)
					}
					io.WriteString(w, `[{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":21}}]`)
				default:
					t.Error("extra write")
				}
			})
			p, basis := planned(t, c)
			if p.Approval.Range.Max != "23" {
				t.Fatal(p.Approval)
			}
			request := thermostat.Request{Capability: delta.Capability, Instance: delta.Instance, Value: []byte("23")}
			d, _ := c.registry.Lookup("heater")
			stale, err := thermostat.Prepare(d, p.Approval, c.Thermostat(basis, heater, "°C"), request)
			if err != nil || stale.Target != "23" {
				t.Fatal(stale.Target, err)
			}
			if _, err := c.ExecuteTemperature(t.Context(), "heater", p, basis); err != nil {
				t.Fatal(err)
			}
			saved, ok := c.ThermostatApproval("heater")
			if !ok || saved.Range.Max != "21" {
				t.Fatal("updated approval unavailable for persistence", saved)
			}
			if got, err := c.ExecuteTemperature(t.Context(), "heater", stale, basis); got != Rejected || err == nil {
				t.Fatal("accepted stale plan", got, err)
			}
			if _, err := c.SetTemperature(t.Context(), "heater", stale, basis); err != thermostat.ErrUnconfirmed {
				t.Fatal("transport accepted stale plan", err)
			}
			next, err := c.PrepareTemperature(t.Context(), "heater", p.Approval, basis, "°C", request)
			if err != nil || next.Target != "21" || next.Approval.Range.Max != "21" {
				t.Errorf("next target %q, range %+v, error %v", next.Target, next.Approval.Range, err)
			}
			if _, err := c.ExecuteTemperature(t.Context(), "heater", next, basis); err != nil || posts.Load() != 2 {
				t.Fatal(err, posts.Load())
			}
			c.stream.publish(nil)
			if latest, ok := c.ThermostatApproval("heater"); !ok || latest != saved {
				t.Fatal("lost approval on disconnect")
			}
			fresh := basis
			fresh.generation++
			c.stream.publish(&liveSnapshot{Snapshot: fresh})
			replanned, err := thermostat.Prepare(d, thermostat.Approval{}, c.Thermostat(fresh, heater, "°C"), request)
			if err != nil || replanned.Approval != saved || replanned.Target != "21" {
				t.Fatal("reconnect widened approval", replanned, err)
			}
		})
	}
}

func TestApprovalAtTransportHandoff(t *testing.T) {
	c := testClient(t, func(http.ResponseWriter, *http.Request) { t.Error("stale plan reached HA") })
	p, basis := planned(t, c)
	for _, id := range []string{"unknown", "room", "heater"} {
		if _, ok := c.ThermostatApproval(id); ok {
			t.Fatal("unexpected approval for", id)
		}
	}
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) {
			narrow := p.Approval
			narrow.Range.Max = "20"
			if _, err := c.approvals[heater].retain(narrow); err != nil {
				t.Error(err)
			}
		},
	})
	if got, err := c.ExecuteTemperature(ctx, "heater", p, basis); got != Rejected || err != thermostat.ErrUnconfirmed {
		t.Fatal(got, err)
	}
}

func TestRejectedTargetRetainsNarrowerGrid(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Error("unexpected readback")
		}
		io.WriteString(w, `[{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":20.5,"target_temp_step":1,"min_temp":18,"max_temp":20}}]`)
	})
	p, basis := planned(t, c)
	if got, err := c.ExecuteTemperature(t.Context(), "heater", p, basis); got != Uncertain || err != thermostat.ErrUnconfirmed {
		t.Fatal(got, err)
	}
	saved, ok := c.ThermostatApproval("heater")
	if !ok || saved.Range.Max != "20" || saved.Range.Min != "18" || saved.Range.Precision != "1" {
		t.Fatal(saved)
	}
}

func TestModeChangeRetainsLimits(t *testing.T) {
	for _, source := range []string{"POST", "readback", "reconciliation", "stream", "unadvertised mode"} {
		t.Run(source, func(t *testing.T) {
			mode := "off"
			if source == "unadvertised mode" {
				mode = "cool"
			}
			narrow := fmt.Sprintf(`{"entity_id":"climate.heater","state":%q,"attributes":{"temperature":20.5,"max_temp":21}}`, mode)
			var posts atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" {
					if source != "readback" && source != "reconciliation" {
						t.Error("unexpected GET")
					}
					io.WriteString(w, narrow)
					return
				}
				if posts.Add(1) == 1 {
					switch source {
					case "reconciliation":
						w.WriteHeader(504)
					case "readback":
						io.WriteString(w, "[]")
					case "stream":
						io.WriteString(w, "["+matching+"]")
					default:
						io.WriteString(w, "["+narrow+"]")
					}
					return
				}
				data, err := io.ReadAll(r.Body)
				if err != nil || string(data) != `{"entity_id":"climate.heater","temperature":21}` {
					t.Errorf("unsafe dispatch: %s (%v)", data, err)
				}
				io.WriteString(w, `[{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":21}}]`)
			})
			p, basis := planned(t, c)
			ctx := t.Context()
			if source == "stream" {
				off, _, err := apply(c.registry, &basis, basis.Generation(), []byte(`{"c":{"climate.heater":{"+":{"s":"off","a":{"max_temp":21}}}}}`))
				if err != nil {
					t.Fatal(err)
				}
				ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
					GotFirstResponseByte: func() { c.stream.publish(&liveSnapshot{Snapshot: *off}) },
				})
			}
			if got, err := c.ExecuteTemperature(ctx, "heater", p, basis); got != Uncertain || err == nil {
				t.Fatal(got, err)
			}
			if source == "reconciliation" {
				rejected, err := c.PrepareTemperature(t.Context(), "heater", p.Approval, basis, "°C", delta)
				if err != thermostat.ErrMode || rejected.Write != nil || rejected.Approval.Range.Max != "21" {
					t.Errorf("reconciliation: %+v, %v", rejected, err)
				}
			}
			if saved, ok := c.ThermostatApproval("heater"); !ok || saved.Range.Max != "21" {
				t.Errorf("retained approval: %+v", saved)
			}
			before := c.Snapshot()
			heat, _, err := apply(c.registry, &before, before.Generation(), []byte(`{"c":{"climate.heater":{"+":{"s":"heat","a":{"temperature":19,"max_temp":23}}}}}`))
			if err != nil {
				t.Fatal(err)
			}
			c.stream.publish(&liveSnapshot{Snapshot: *heat})
			request := thermostat.Request{Capability: delta.Capability, Instance: delta.Instance, Value: []byte("23")}
			next, err := c.PrepareTemperature(t.Context(), "heater", p.Approval, *heat, "°C", request)
			if err != nil || next.Target != "21" {
				t.Fatalf("target after heating resumed: %q, %v", next.Target, err)
			}
			if _, err := c.ExecuteTemperature(t.Context(), "heater", next, *heat); err != nil || posts.Load() != 2 {
				t.Fatal(err, posts.Load())
			}
		})
	}
}
