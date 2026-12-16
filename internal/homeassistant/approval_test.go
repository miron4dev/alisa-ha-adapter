package homeassistant

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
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
			if _, err := c.stream.approvals[heater].retain(narrow); err != nil {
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

func TestRejectedEvidenceRetainsLimits(t *testing.T) {
	const (
		off       = `"state":"off","attributes":{"max_temp":21,"temperature":20.5}`
		noFeature = `"state":"heat","attributes":{"max_temp":21,"temperature":20.5,"supported_features":0}`
		dual      = `"state":"heat","attributes":{"max_temp":21,"temperature":20.5,"target_temp_high":21}`
	)
	for _, tc := range []struct {
		name, source, rest, stream, want string
	}{
		{"off during POST", "POST", off, "", "21"},
		{"off during readback", "readback", off, "", "21"},
		{"off during reconciliation", "reconciliation", off, "", "21"},
		{"off on stream", "POST", "", `"s":"off","a":{"max_temp":21}`, "21"},
		{"incompatible step on stream", "POST", "", `"a":{"max_temp":21,"target_temp_step":0.3}`, "21"},
		{"incompatible step on POST", "POST", `"state":"heat","attributes":{"max_temp":21,"temperature":20.5,"target_temp_step":0.3}`, "", "21"},
		{"unadvertised mode", "POST", `"state":"cool","attributes":{"max_temp":21,"temperature":20.5}`, "", "21"},
		{"feature removed during POST", "POST", noFeature, "", "21"},
		{"feature removed during GET", "readback", noFeature, "", "21"},
		{"feature removed during reconciliation", "reconciliation", noFeature, "", "21"},
		{"stream narrows during reconciliation", "reconciliation", noFeature, `"a":{"max_temp":20}`, "20"},
		{"stream narrows during failed read", "reconciliation", "", `"a":{"max_temp":20}`, "20"},
		{"feature removed on stream", "POST", "", `"a":{"supported_features":0,"max_temp":21}`, "21"},
		{"dual target", "POST", dual, "", "21"},
		{"dual target on stream", "POST", "", `"a":{"target_temp_low":18,"max_temp":21}`, "21"},
		{"tighter REST limit", "POST", `"state":"heat","attributes":{"max_temp":19,"temperature":20.5}`, `"a":{"max_temp":20}`, "19"},
		{"tighter stream limit", "POST", noFeature, `"a":{"max_temp":19}`, "19"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := matching
			if tc.rest != "" {
				response = `{"entity_id":"climate.heater",` + tc.rest + "}"
			}
			var posts, reads atomic.Int32
			var recoveryRead atomic.Bool
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" {
					if recoveryRead.CompareAndSwap(true, false) {
						io.WriteString(w, `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":18,"supported_features":1,"hvac_modes":["heat"],"min_temp":17,"max_temp":23,"target_temp_step":0.5}}`)
						return
					}
					if reads.Add(1) != 1 || tc.source == "POST" {
						t.Error("unexpected GET")
					}
					if tc.rest == "" {
						w.WriteHeader(504)
						return
					}
					io.WriteString(w, response)
					return
				}
				if posts.Add(1) == 1 {
					switch tc.source {
					case "reconciliation":
						w.WriteHeader(504)
					case "readback":
						io.WriteString(w, "[]")
					default:
						io.WriteString(w, "["+response+"]")
					}
					return
				}
				data, err := io.ReadAll(r.Body)
				if err != nil || string(data) != `{"entity_id":"climate.heater","temperature":`+tc.want+`}` {
					t.Errorf("unsafe dispatch: %s (%v)", data, err)
				}
				io.WriteString(w, `[{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":`+tc.want+`}}]`)
			})
			p, basis := planned(t, c)
			postCtx, reconcileCtx := t.Context(), t.Context()
			if tc.stream != "" {
				event := `{"c":{"climate.heater":{"+":{` + tc.stream + `}}}}`
				update, _, err := apply(c.registry, &basis, basis.Generation(), []byte(event))
				if err != nil {
					t.Fatal(err)
				}
				ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
					GotFirstResponseByte: func() { c.stream.publish(&liveSnapshot{Snapshot: *update}) },
				})
				if tc.source == "reconciliation" {
					reconcileCtx = ctx
				} else {
					postCtx = ctx
				}
			}
			if got, err := c.ExecuteTemperature(postCtx, "heater", p, basis); got != Uncertain || err == nil {
				t.Fatal(got, err)
			}
			if tc.source == "reconciliation" {
				rejected, err := c.PrepareTemperature(reconcileCtx, "heater", p.Approval, basis, "°C", delta)
				wantErr := thermostat.ErrMode
				if tc.rest == "" {
					wantErr = ErrStatus
				}
				if err != wantErr || rejected.Write != nil || rejected.Approval.Range.Max != tc.want {
					t.Errorf("reconciliation: %+v, %v", rejected, err)
				}
			}
			if saved, ok := c.ThermostatApproval("heater"); !ok || saved.Range.Max != tc.want {
				t.Errorf("retained approval: %+v", saved)
			}
			// Restore single-target heating with the wider range. Start below
			// every expected maximum so the next command must send a POST.
			before := c.Snapshot()
			heat, _, err := apply(c.registry, &before, before.Generation(), []byte(`{"c":{"climate.heater":{"+":{"s":"heat","a":{"temperature":18,"supported_features":1,"target_temp_low":null,"max_temp":23,"target_temp_step":0.5}}}}}`))
			if err != nil {
				t.Fatal(err)
			}
			c.stream.publish(&liveSnapshot{Snapshot: *heat})
			// A REST eligibility conflict requires a fresh read. A valid
			// narrower maximum alone already constrains the next plan.
			recoveryRead.Store(tc.rest != "" && tc.name != "tighter REST limit")
			request := thermostat.Request{Capability: delta.Capability, Instance: delta.Instance, Value: []byte("23")}
			next, err := c.PrepareTemperature(t.Context(), "heater", p.Approval, *heat, "°C", request)
			if err != nil || string(next.Target) != tc.want || recoveryRead.Load() {
				t.Errorf("target after heating resumed: %q, %v", next.Target, err)
			}
			if _, err := c.ExecuteTemperature(t.Context(), "heater", next, *heat); err != nil || posts.Load() != 2 {
				t.Fatal(err, posts.Load())
			}
		})
	}
}

// Both events arrive before the POST finishes. The later observation restores
// write support but must not erase the first event's stricter hardware grid.
func TestTransientRestrictionDuringPost(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "["+matching+"]")
	})
	p, basis := planned(t, c)
	narrow, _, err := apply(c.registry, &basis, basis.Generation(), []byte(`{"c":{"climate.heater":{"+":{"a":{"max_temp":20,"supported_features":0}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	wide, _, err := apply(c.registry, narrow, basis.Generation(), []byte(`{"c":{"climate.heater":{"+":{"a":{"max_temp":23,"supported_features":1}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		GotFirstResponseByte: func() {
			c.stream.publish(&liveSnapshot{Snapshot: *narrow})
			c.stream.publish(&liveSnapshot{Snapshot: *wide})
		},
	})
	if got, err := c.ExecuteTemperature(ctx, "heater", p, basis); got != Uncertain || err != thermostat.ErrUnconfirmed {
		t.Errorf("confirmed outside the observed range: %v, %v", got, err)
	}
	if saved, ok := c.ThermostatApproval("heater"); !ok || saved.Range.Max != "20" {
		t.Errorf("lost transient maximum: %+v", saved)
	}
}

func TestStreamRestrictionRequiresVerifiedGeneration(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "["+matching+"]")
	})
	p, basis := planned(t, c)
	if _, err := c.ExecuteTemperature(t.Context(), "heater", p, basis); err != nil {
		t.Fatal(err)
	}
	c.stream.publish(nil)
	fresh := basis
	fresh.generation++
	c.stream.publish(&liveSnapshot{Snapshot: fresh})
	event := []byte(`{"c":{"climate.heater":{"+":{"a":{"max_temp":21}}}}}`)
	next, _, err := apply(c.registry, &fresh, fresh.Generation(), event)
	if err != nil {
		t.Fatal(err)
	}
	c.stream.publish(&liveSnapshot{Snapshot: *next})
	if saved, ok := c.ThermostatApproval("heater"); !ok || saved != p.Approval {
		t.Fatalf("used unverified temperature unit after reconnect: %+v", saved)
	}
	plan, err := c.PrepareTemperature(t.Context(), "heater", p.Approval, *next, "°C", delta)
	if err != nil || plan.Approval.Range.Max != "21" {
		t.Fatal(plan, err)
	}
	if saved, ok := c.ThermostatApproval("heater"); !ok || saved != plan.Approval {
		t.Fatalf("lost verified limits after reconnect: %+v", saved)
	}
}

// reconnected approves a 23°C maximum on the first subscription, then
// replaces it with a second one that reports the heater as given.
func reconnected(t *testing.T, c *Client, entity string) (thermostat.Approval, Snapshot) {
	t.Helper()
	p, basis := planned(t, c)
	if _, err := c.ExecuteTemperature(t.Context(), "heater", p, basis); err != nil {
		t.Fatal(err)
	}
	saved, ok := c.ThermostatApproval("heater")
	if !ok || saved.Range.Max != "23" {
		t.Fatal(saved)
	}
	c.stream.publish(nil)
	fresh, _, err := apply(c.registry, nil, basis.Generation()+1, []byte(`{"a":{"climate.heater":{`+entity+`}}}`))
	if err != nil {
		t.Fatal(err)
	}
	c.stream.publish(&liveSnapshot{Snapshot: *fresh})
	return saved, *fresh
}

func publishChange(t *testing.T, c *Client, patch string) Snapshot {
	t.Helper()
	before := c.Snapshot()
	next, _, err := apply(c.registry, &before, before.Generation(), []byte(`{"c":{"climate.heater":{"+":`+patch+`}}}`))
	if err != nil {
		t.Fatal(err)
	}
	c.stream.publish(&liveSnapshot{Snapshot: *next})
	return *next
}

// Command eligibility is independent of the installation unit and the range.
// A rejected command still verifies the unit for its subscription, so a later
// stream restriction survives the report that lifts it again.
func TestRejectedCommandVerifiesUnit(t *testing.T) {
	const limits = `"min_temp":17,"max_temp":23,"target_temp_step":0.5,"hvac_modes":["heat"]`
	absolute := thermostat.Request{Capability: delta.Capability, Instance: delta.Instance, Value: []byte("20")}
	invalid := absolute
	invalid.Value = []byte(`"20"`)
	for _, tc := range []struct {
		name, entity string
		request      thermostat.Request
		err          error
	}{
		{"thermostat off", `"s":"off","a":{` + limits + `,"supported_features":1}`, absolute, thermostat.ErrOff},
		{"unsupported feature", `"s":"heat","a":{` + limits + `,"supported_features":0,"temperature":19}`, absolute, thermostat.ErrMode},
		{"invalid request", `"s":"heat","a":{` + limits + `,"supported_features":1,"temperature":19}`, invalid, thermostat.ErrInvalidValue},
		{"unavailable device", `"s":"unavailable","a":{` + limits + `,"supported_features":1}`, absolute, thermostat.ErrUnavailable},
		{"successful planning", `"s":"heat","a":{` + limits + `,"supported_features":1,"temperature":19}`, absolute, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posts atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" {
					t.Error("unexpected GET")
				}
				if posts.Add(1) == 1 {
					io.WriteString(w, "["+matching+"]")
					return
				}
				data, err := io.ReadAll(r.Body)
				if err != nil || string(data) != `{"entity_id":"climate.heater","temperature":21}` {
					t.Errorf("unsafe dispatch: %s (%v)", data, err)
				}
				io.WriteString(w, `[{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":21}}]`)
			})
			saved, fresh := reconnected(t, c, tc.entity)
			plan, err := c.PrepareTemperature(t.Context(), "heater", saved, fresh, "°C", tc.request)
			if err != tc.err || plan.Approval != saved {
				t.Fatalf("planning after reconnect: %+v, %v", plan, err)
			}
			publishChange(t, c, `{"a":{"max_temp":21}}`)
			heat := publishChange(t, c, `{"s":"heat","a":{"max_temp":23,"supported_features":1,"temperature":18}}`)
			if retained, ok := c.ThermostatApproval("heater"); !ok || retained.Range.Max != "21" {
				t.Errorf("lost stream restriction after a rejected command: %+v", retained)
			}
			saved, _ = c.ThermostatApproval("heater")
			request := thermostat.Request{Capability: delta.Capability, Instance: delta.Instance, Value: []byte("23")}
			next, err := c.PrepareTemperature(t.Context(), "heater", saved, heat, "°C", request)
			if err != nil || next.Target != "21" {
				t.Errorf("target after the maximum was restored: %q, %v", next.Target, err)
			}
			if _, err := c.ExecuteTemperature(t.Context(), "heater", next, heat); err != nil || posts.Load() != 2 {
				t.Fatal(err, posts.Load())
			}
		})
	}
}

// A rejected command never retains malformed metadata or limits reported
// under an unverified installation unit.
func TestRejectedCommandValidatesRestrictions(t *testing.T) {
	absolute := thermostat.Request{Capability: delta.Capability, Instance: delta.Instance, Value: []byte("20")}
	for _, tc := range []struct{ name, unit, max, want string }{
		{"malformed maximum", "°C", `"21"`, "20"},
		{"unverified unit", "°F", "21", "23"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, "["+matching+"]")
			})
			entity := `"s":"off","a":{"min_temp":17,"max_temp":` + tc.max + `,"target_temp_step":0.5,"hvac_modes":["heat"],"supported_features":1}`
			saved, fresh := reconnected(t, c, entity)
			plan, err := c.PrepareTemperature(t.Context(), "heater", saved, fresh, tc.unit, absolute)
			if err != thermostat.ErrOff || plan.Approval != saved {
				t.Fatalf("rejected command changed the approval: %+v, %v", plan, err)
			}
			if retained, _ := c.ThermostatApproval("heater"); retained != saved {
				t.Fatalf("retained invalid limits: %+v", retained)
			}
			publishChange(t, c, `{"a":{"max_temp":20}}`)
			if retained, _ := c.ThermostatApproval("heater"); retained.Range.Max != tc.want {
				t.Errorf("stream restriction: %+v", retained)
			}
		})
	}
}

// persisted is the approval a restarted dispatcher passes back.
var persisted = thermostat.Approval{
	Limits: device.Limits{Min: "16", Max: "24"},
	Range:  device.Range{Min: "17", Max: "23", Precision: "0.5"},
}

// restarted starts a fresh client on its first subscription.
func restarted(t *testing.T, want string, initial string) (*Client, Snapshot, *atomic.Int32) {
	t.Helper()
	var posts atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if posts.Add(1) != 1 || r.Method != "POST" || err != nil ||
			string(data) != `{"entity_id":"climate.heater","temperature":`+want+`}` {
			t.Errorf("unsafe request: %s %s (%v)", r.Method, data, err)
		}
		io.WriteString(w, `[{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":`+want+`}}]`)
	})
	basis, _, err := apply(c.registry, nil, 1, []byte(initial))
	if err != nil {
		t.Fatal(err)
	}
	c.stream.publish(&liveSnapshot{Snapshot: *basis})
	return c, *basis, &posts
}

// After a restart only the persisted approval is known. Retain it whether
// the thermostat is missing or unavailable, so that the first stream
// restriction survives a later wider report.
func TestRestartRetainsPersistedApproval(t *testing.T) {
	const metadata = `"min_temp":17,"max_temp":21,"target_temp_step":0.5,"hvac_modes":["heat"],"supported_features":1,"temperature":18`
	absolute := thermostat.Request{Capability: delta.Capability, Instance: delta.Instance, Value: []byte("20")}
	for _, tc := range []struct{ name, initial, appear string }{
		{"missing", `{"a":{}}`, `{"a":{"climate.heater":{"s":"heat","a":{` + metadata + `}}}}`},
		{"unavailable", `{"a":{"climate.heater":{"s":"unavailable","a":{}}}}`, `{"c":{"climate.heater":{"+":{"s":"heat","a":{` + metadata + `}}}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, basis, posts := restarted(t, "21", tc.initial)
			plan, err := c.PrepareTemperature(t.Context(), "heater", persisted, basis, "°C", absolute)
			if err != thermostat.ErrUnavailable || plan.Approval != persisted {
				t.Fatalf("planning without the thermostat: %+v, %v", plan, err)
			}
			if saved, ok := c.ThermostatApproval("heater"); !ok || saved != persisted {
				t.Errorf("persisted approval not retained: %+v", saved)
			}
			appeared, _, err := apply(c.registry, &basis, basis.Generation(), []byte(tc.appear))
			if err != nil {
				t.Fatal(err)
			}
			c.stream.publish(&liveSnapshot{Snapshot: *appeared})
			heat := publishChange(t, c, `{"a":{"max_temp":23}}`)
			if saved, ok := c.ThermostatApproval("heater"); !ok || saved.Range.Max != "21" {
				t.Errorf("lost stream restriction: %+v", saved)
			}
			request := thermostat.Request{Capability: delta.Capability, Instance: delta.Instance, Value: []byte("23")}
			next, err := c.PrepareTemperature(t.Context(), "heater", persisted, heat, "°C", request)
			if err != nil || next.Target != "21" {
				t.Errorf("target after the maximum was restored: %q, %v", next.Target, err)
			}
			if _, err := c.ExecuteTemperature(t.Context(), "heater", next, heat); err != nil || posts.Load() != 1 {
				t.Fatal(err, posts.Load())
			}
		})
	}
}

// Limits persisted as 16.00 and 24.0 match the configured 16 and 24. The
// client retains them in the configured form, so writes resume on recovery.
func TestReformattedApprovalAfterRecovery(t *testing.T) {
	const metadata = `"min_temp":17,"max_temp":23,"target_temp_step":0.5,"hvac_modes":["heat"],"supported_features":1`
	reformatted := persisted
	reformatted.Limits = device.Limits{Min: "16.00", Max: "24.0"}
	absolute := thermostat.Request{Capability: delta.Capability, Instance: delta.Instance, Value: []byte("20")}
	for _, initial := range []string{"unavailable", "off"} {
		t.Run(initial, func(t *testing.T) {
			c, basis, posts := restarted(t, "20", `{"a":{"climate.heater":{"s":"`+initial+`","a":{`+metadata+`}}}}`)
			plan, err := c.PrepareTemperature(t.Context(), "heater", reformatted, basis, "°C", absolute)
			if err == nil || plan.Approval != persisted {
				t.Fatalf("rejected command: %+v, %v", plan, err)
			}
			if saved, ok := c.ThermostatApproval("heater"); !ok || saved != persisted {
				t.Errorf("retained approval: %+v", saved)
			}
			heat := publishChange(t, c, `{"s":"heat","a":{"temperature":18}}`)
			for _, last := range []thermostat.Approval{reformatted, plan.Approval} {
				next, err := c.PrepareTemperature(t.Context(), "heater", last, heat, "°C", absolute)
				if err != nil || next.Target != "20" || next.Approval != persisted {
					t.Fatalf("recovered with %+v: %+v, %v", last.Limits, next, err)
				}
			}
			next, _ := c.PrepareTemperature(t.Context(), "heater", reformatted, heat, "°C", absolute)
			if _, err := c.ExecuteTemperature(t.Context(), "heater", next, heat); err != nil || posts.Load() != 1 {
				t.Fatal(err, posts.Load())
			}
		})
	}
}

// A sensor has no approval, and an unusable persisted approval stays with the
// caller. Neither reaches the client, and writes stay blocked.
func TestPrepareTemperatureRetainsOnlyValidApprovals(t *testing.T) {
	const off = `{"a":{"climate.heater":{"s":"off","a":{"min_temp":17,"max_temp":23,"target_temp_step":0.5,"hvac_modes":["heat"],"supported_features":1}}}}`
	c, basis, posts := restarted(t, "20", off)
	absolute := thermostat.Request{Capability: delta.Capability, Instance: delta.Instance, Value: []byte("20")}
	if plan, err := c.PrepareTemperature(t.Context(), "room", persisted, basis, "°C", absolute); err != device.ErrInvalidAction || plan != (thermostat.Plan{}) {
		t.Fatalf("sensor: %+v, %v", plan, err)
	}
	corrupt := persisted
	corrupt.Range.Min = "15" // below the configured minimum
	plan, err := c.PrepareTemperature(t.Context(), "heater", corrupt, basis, "°C", absolute)
	if err != thermostat.ErrOff || plan.Approval != corrupt {
		t.Fatalf("off: %+v, %v", plan, err)
	}
	if saved, ok := c.ThermostatApproval("heater"); ok {
		t.Fatalf("retained an unusable approval: %+v", saved)
	}
	heat := publishChange(t, c, `{"s":"heat","a":{"temperature":18}}`)
	if saved, ok := c.ThermostatApproval("heater"); ok {
		t.Fatalf("stream replaced a corrupt approval: %+v", saved)
	}
	plan, err = c.PrepareTemperature(t.Context(), "heater", corrupt, heat, "°C", absolute)
	if err != thermostat.ErrApproval || plan.Write != nil || plan.Approval != corrupt || posts.Load() != 0 {
		t.Fatalf("heat: %+v, %v", plan, err)
	}
}

// The first plan must track restrictions even when no persisted approval
// applies. A numeric change to the household limits starts a new approval.
func TestRestartRestrictionDuringPlanning(t *testing.T) {
	revised := persisted
	revised.Limits.Max = "25"
	for _, tc := range []struct {
		name string
		last thermostat.Approval
	}{
		{"restart", persisted},
		{"first deployment", thermostat.Approval{}},
		{"revised limits", revised},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkRestrictionDuringPlanning(t, tc.last)
		})
	}
}

func checkRestrictionDuringPlanning(t *testing.T, last thermostat.Approval) {
	t.Helper()
	const heat = `{"a":{"climate.heater":{"s":"heat","a":{"min_temp":17,"max_temp":23,"target_temp_step":0.5,"hvac_modes":["heat"],"supported_features":1,"temperature":18}}}}`
	c, basis, posts := restarted(t, "21", heat)
	request := thermostat.Request{Capability: delta.Capability, Instance: delta.Instance, Value: []byte("23")}
	narrow, _, err := apply(c.registry, &basis, basis.Generation(), []byte(`{"c":{"climate.heater":{"+":{"a":{"max_temp":21}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	wide, _, err := apply(c.registry, narrow, basis.Generation(), []byte(`{"c":{"climate.heater":{"+":{"a":{"max_temp":23}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	slot := c.stream.approvals[heater]

	// Planning reads the target tracker under its lock. Holding it parks the
	// command after unit verification and before planning completes.
	c.stream.targets.Lock()
	locked := true
	defer func() {
		if locked {
			c.stream.targets.Unlock()
		}
	}()
	type result struct {
		plan thermostat.Plan
		err  error
	}
	done := make(chan result, 1)
	go func() {
		plan, err := c.PrepareTemperature(t.Context(), "heater", last, basis, "°C", request)
		done <- result{plan, err}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		slot.Lock()
		verified, initial := slot.verified, slot.value
		slot.Unlock()
		if verified == basis.Generation() {
			if initial != persisted {
				t.Fatalf("verified before establishing the initial range: %+v", initial)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("command never verified the unit")
		}
		time.Sleep(time.Millisecond)
	}
	// Apply both reports exactly as publication does for this subscription.
	slot.observeStream(basis.Generation(), narrow.entities[heater])
	slot.observeStream(basis.Generation(), wide.entities[heater])
	c.stream.targets.Unlock()
	locked = false

	// Depending on when planning read the approval, the command is either
	// rejected as stale or plans the narrower target. Neither may reach 23°C.
	first := <-done
	if first.err != nil && first.err != thermostat.ErrUnconfirmed || first.err == nil && first.plan.Target != "21" ||
		first.plan.Approval.Range.Max != "21" {
		t.Errorf("command during the restriction: %+v, %v", first.plan, first.err)
	}
	if saved, ok := c.ThermostatApproval("heater"); !ok || saved.Range.Max != "21" {
		t.Errorf("lost restriction published during planning: %+v", saved)
	}
	next, err := c.PrepareTemperature(t.Context(), "heater", last, basis, "°C", request)
	if err != nil || next.Target != "21" {
		t.Errorf("next target: %q, %v", next.Target, err)
	}
	if _, err := c.ExecuteTemperature(t.Context(), "heater", next, basis); err != nil || posts.Load() != 1 {
		t.Fatal(err, posts.Load())
	}
}

// A missing thermostat can first supply usable metadata on the stream.
// Only a complete, supported observation may establish the initial approval.
func TestFirstApprovalAfterMissingEntity(t *testing.T) {
	c, basis, posts := restarted(t, "21", `{"a":{}}`)
	request := thermostat.Request{Capability: delta.Capability, Instance: delta.Instance, Value: []byte("23")}
	plan, err := c.PrepareTemperature(t.Context(), "heater", thermostat.Approval{}, basis, "°C", request)
	if err != thermostat.ErrUnavailable || plan.Approval != (thermostat.Approval{}) {
		t.Fatal(plan, err)
	}
	const event = `{"a":{"climate.heater":{"s":"heat","a":{"min_temp":17,"max_temp":19,"target_temp_step":0.5,"hvac_modes":["heat"],"supported_features":0,"temperature":18}}}}`
	added, _, err := apply(c.registry, &basis, basis.Generation(), []byte(event))
	if err != nil {
		t.Fatal(err)
	}
	c.stream.publish(&liveSnapshot{Snapshot: *added})
	if _, ok := c.ThermostatApproval("heater"); ok {
		t.Fatal("unsupported hardware established an approval")
	}
	publishChange(t, c, `{"a":{"supported_features":1,"max_temp":21}}`)
	wide := publishChange(t, c, `{"a":{"max_temp":23}}`)
	if saved, ok := c.ThermostatApproval("heater"); !ok || saved.Range.Max != "21" {
		t.Errorf("lost first valid range: %+v", saved)
	}
	next, err := c.PrepareTemperature(t.Context(), "heater", plan.Approval, wide, "°C", request)
	if err != nil || next.Target != "21" {
		t.Fatalf("next target: %q, %v", next.Target, err)
	}
	if _, err := c.ExecuteTemperature(t.Context(), "heater", next, wide); err != nil || posts.Load() != 1 {
		t.Fatal(err, posts.Load())
	}
}

func TestFirstApprovalRequiresVerifiedCelsius(t *testing.T) {
	const heat = `{"a":{"climate.heater":{"s":"heat","a":{"min_temp":17,"max_temp":23,"target_temp_step":0.5,"hvac_modes":["heat"],"supported_features":1,"temperature":18}}}}`
	c, basis, posts := restarted(t, "21", heat)
	if _, err := c.PrepareTemperature(t.Context(), "heater", thermostat.Approval{}, basis, "°F", delta); err == nil {
		t.Fatal("accepted a non-Celsius installation")
	}
	publishChange(t, c, `{"a":{"max_temp":21}}`)
	if saved, ok := c.ThermostatApproval("heater"); ok || posts.Load() != 0 {
		t.Fatalf("unverified subscription established an approval: %+v", saved)
	}
}
