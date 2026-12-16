package thermostat

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
)

const rangeCapability = "devices.capabilities.range"

func absolute(value string) Request {
	return Request{Capability: rangeCapability, Instance: "temperature", Value: json.RawMessage(value)}
}

func relative(value string) Request {
	r := absolute(value)
	r.Relative = json.RawMessage("true")
	return r
}

// target returns s with a confirmed target.
func target(s Snapshot, value string) Snapshot { return with(s, "temperature", value) }

// TestB15Sequence sets 21, raises by two and lowers by two through the
// planner, confirming each target as the transport would.
func TestB15Sequence(t *testing.T) {
	heat := lookup(t, load(t, "household"), "living-heat")
	s := target(fixture(t, "heat"), "19.0")
	var got []string
	for _, r := range []Request{absolute("21"), relative("2"), relative("-2")} {
		p, err := Prepare(heat, Approval{}, s, r)
		if err != nil || p.NoOp() {
			t.Fatalf("%s: %v, %v", r.Value, p, err)
		}
		got = append(got, string(p.Target))
		s = target(s, string(p.Write.Temperature))
	}
	if fmt.Sprint(got) != "[21 23 21]" {
		t.Errorf("sequence %v, want 21 → 23 → 21", got)
	}
}

// TestWorkedCommand checks the specification's worked command: a relative
// +2 from a 21 °C target with the room at 20.4 °C.
func TestWorkedCommand(t *testing.T) {
	heat := lookup(t, load(t, "household"), "living-heat")
	s := fixture(t, "heat")
	if string(s.Attributes["current_temperature"]) != "20.4" {
		t.Fatal("fixture lost the room reading")
	}
	var r Request
	if err := json.Unmarshal([]byte(`{"type":"devices.capabilities.range","instance":"temperature","relative":true,"value":2}`), &struct {
		Capability *string          `json:"type"`
		Instance   *string          `json:"instance"`
		Relative   *json.RawMessage `json:"relative"`
		Value      *json.RawMessage `json:"value"`
	}{&r.Capability, &r.Instance, &r.Relative, &r.Value}); err != nil {
		t.Fatal(err)
	}
	p, err := Prepare(heat, Approval{}, s, r)
	if err != nil || p.NoOp() || p.Write.Operation != device.SetTargetTemperature {
		t.Fatalf("plan %v, %v", p, err)
	}
	body, err := json.Marshal(p.Write)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != `{"entity_id":"climate.living_room","temperature":23}` {
		t.Errorf("HA body %s", body)
	}
}

// TestPrepare covers B15 values against HA 5–25 °C at step 0.5 and the
// household approval of 16–24.
func TestPrepare(t *testing.T) {
	heat := lookup(t, load(t, "household"), "living-heat")
	at21 := fixture(t, "heat")
	at24 := target(at21, "24")
	offGrid := target(at21, "20.3")
	stale := at21
	stale.Confirmed = false
	for _, tc := range []struct {
		name string
		s    Snapshot
		r    Request
		want string // resulting target
		noop bool
	}{
		{"absolute", at21, absolute("22"), "22", false},
		{"relative flag false", at21, Request{rangeCapability, "temperature", json.RawMessage("22"), json.RawMessage("false")}, "22", false},
		{"unchanged absolute", at21, absolute("21"), "21", true},
		{"unchanged after rounding", at21, absolute("20.9"), "21", true},
		{"zero delta", at21, relative("0"), "21", true},
		{"tie rounds up", at21, absolute("20.25"), "20.5", false},
		{"tie rounds up again", at21, absolute("20.75"), "21", true},
		{"below a tie", at21, absolute("20.2499"), "20", false},
		{"just below a tie", at21, absolute("20.2499999999999999999"), "20", false},
		{"above a tie", at21, absolute("20.2501"), "20.5", false},
		{"relative tie", at21, relative("-0.25"), "21", true},
		{"relative fraction", at21, relative("0.5"), "21.5", false},
		{"exponent", at21, absolute("2.05e1"), "20.5", false},
		{"above max", at21, absolute("30"), "24", false},
		{"below min", at21, absolute("10"), "16", false},
		{"far below zero", at21, absolute("-1e300"), "16", false},
		{"relative above max", at21, relative("10"), "24", false},
		{"relative below min", at21, relative("-10"), "16", false},
		{"clamped and unchanged", at24, relative("2"), "24", true},
		{"at max", at24, absolute("24"), "24", true},
		{"off-grid target", offGrid, relative("0"), "20.5", false},
		{"off-grid target lowered", offGrid, relative("-1"), "19.5", false},
		{"unconfirmed absolute writes", stale, absolute("21"), "21", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Prepare(heat, Approval{}, tc.s, tc.r)
			if err != nil || string(p.Target) != tc.want || p.NoOp() != tc.noop {
				t.Fatalf("got %v %v, %v; want %s noop=%v", p.Target, p.Write, err, tc.want, tc.noop)
			}
			if !tc.noop && *p.Write != (Write{device.SetTargetTemperature, "climate.living_room", json.Number(tc.want)}) {
				t.Errorf("write %+v", *p.Write)
			}
		})
	}
}

func TestPlanCarriesNarrowerApproval(t *testing.T) {
	d := lookup(t, load(t, "household"), "living-heat")
	wide := fixture(t, "heat")
	narrow := with(wide, "min_temp", "17", "max_temp", "23", "target_temp_step", "1")
	for _, request := range []Request{absolute("21"), relative("5")} {
		p, err := Prepare(d, Approval{}, narrow, request)
		if err != nil || p.Approval.Range != rng("17", "23", "1") {
			t.Fatalf("plan lost narrowing: %+v, %v", p, err)
		}
		next, err := Prepare(d, p.Approval, wide, absolute("24"))
		if err != nil || next.Target != "23" || next.Approval != p.Approval {
			t.Fatalf("plan widened: %+v, %v", next, err)
		}
	}
}

func TestFailedRequestKeepsNarrowerApproval(t *testing.T) {
	d := lookup(t, load(t, "household"), "living-heat")
	_, limits, _ := d.Thermostat()
	wide := fixture(t, "heat")
	last, err := Evaluate(limits, Approval{}, wide)
	if err != nil {
		t.Fatal(err)
	}
	narrow := with(wide, "min_temp", "17", "max_temp", "23", "target_temp_step", "1")
	narrow.Confirmed = false
	off := narrow
	off.State = "off"
	for _, tc := range []struct {
		name string
		s    Snapshot
		r    Request
		err  error
	}{
		{"unconfirmed relative", narrow, relative("1"), ErrUnconfirmed},
		{"missing target", target(narrow, "null"), absolute("22"), ErrUnconfirmed},
		{"off", off, absolute("22"), ErrOff},
		{"feature removed", with(narrow, attrFeatures, "0"), absolute("22"), ErrMode},
		{"missing features", with(narrow, attrFeatures, ""), absolute("22"), ErrMetadata},
		{"dual target", with(narrow, attrHigh, "23"), relative("1"), ErrMode},
		{"invalid value", narrow, absolute("null"), ErrInvalidValue},
		{"unsupported action", narrow, Request{}, device.ErrInvalidAction},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Prepare(d, last, tc.s, tc.r)
			if !errors.Is(err, tc.err) || p.Write != nil || p.Target != "" || p.NoOp() {
				t.Fatalf("unexpected result %+v, %v", p, err)
			}
			next, err := Prepare(d, p.Approval, wide, absolute("24"))
			if err != nil || next.Target != "23" || next.Approval.Range != rng("17", "23", "1") {
				t.Fatalf("lost restrictions after rejected request: %+v, %v", next, err)
			}
		})
	}
}

func TestUnadvertisedActiveMode(t *testing.T) {
	d := lookup(t, load(t, "household"), "living-heat")
	_, limits, _ := d.Thermostat()
	last := Approval{limits, rng("16", "24", "0.5")}
	for _, tc := range []struct{ active, modes string }{
		{"heat", `["off","cool"]`},
		{"cool", `["off","heat"]`},
	} {
		t.Run(tc.active, func(t *testing.T) {
			s := with(fixture(t, "heat"), "hvac_modes", tc.modes, "min_temp", "17")
			s.State = tc.active
			if r, err := Preview(limits, s); !errors.Is(err, ErrMetadata) || r != (device.Range{}) {
				t.Errorf("preview = %v, %v", r, err)
			}
			for _, req := range []Request{absolute("22"), relative("1"), relative("0")} {
				p, err := Prepare(d, last, s, req)
				want := Approval{limits, rng("17", "24", "0.5")}
				if !errors.Is(err, ErrMetadata) || p != (Plan{Approval: want}) {
					t.Errorf("plan = %+v, %v", p, err)
				}
			}
		})
	}
}

func TestWritableModes(t *testing.T) {
	d := lookup(t, load(t, "household"), "living-heat")
	s := with(fixture(t, "heat"), "hvac_modes", `["heat","cool","auto","dry","fan_only","off"]`)
	for _, mode := range []string{"heat", "cool", "auto", "dry", "fan_only", "unexpected"} {
		t.Run(mode, func(t *testing.T) {
			s.State = mode
			for _, r := range []Request{absolute("22"), relative("0")} {
				p, err := Prepare(d, Approval{}, s, r)
				if mode == "heat" || mode == "cool" {
					if err != nil || p.NoOp() != (r.Relative != nil) {
						t.Errorf("single target: %+v, %v", p, err)
					}
				} else if !errors.Is(err, ErrMode) || Code(err) != "INVALID_ACTION" || p.Write != nil || p.NoOp() {
					t.Errorf("unsupported mode: %+v, %v", p, err)
				}
			}
		})
	}
}

// TestPrepareErrors covers B16 and the stale-confirmation cases. No error
// produces a write.
func TestPrepareErrors(t *testing.T) {
	r := load(t, "household")
	heat, air := lookup(t, r, "living-heat"), lookup(t, r, "living-air")
	studio := lookup(t, load(t, "studio"), "studio-control") // Approved step 0.5.
	ok := fixture(t, "heat")
	stale := ok
	stale.Confirmed = false
	old := ok
	old.Current = false
	state := func(st string) Snapshot { s := ok; s.State = st; return s }
	request := func(value, rel string) Request {
		r := absolute(value)
		if rel != "" {
			r.Relative = json.RawMessage(rel)
		}
		return r
	}
	for _, tc := range []struct {
		name string
		d    *device.Device
		s    Snapshot
		r    Request
		err  error
		code string
	}{
		{"string value", heat, ok, request(`"21"`, ""), ErrInvalidValue, "INVALID_VALUE"},
		{"null value", heat, ok, request("null", ""), ErrInvalidValue, "INVALID_VALUE"},
		{"boolean value", heat, ok, request("true", ""), ErrInvalidValue, "INVALID_VALUE"},
		{"object value", heat, ok, request(`{"value":21}`, ""), ErrInvalidValue, "INVALID_VALUE"},
		{"array value", heat, ok, request("[21]", ""), ErrInvalidValue, "INVALID_VALUE"},
		{"missing value", heat, ok, request("", ""), ErrInvalidValue, "INVALID_VALUE"},
		{"NaN", heat, ok, request("NaN", ""), ErrInvalidValue, "INVALID_VALUE"},
		{"infinity", heat, ok, request("Infinity", ""), ErrInvalidValue, "INVALID_VALUE"},
		{"overflow", heat, ok, request("1e309", ""), ErrInvalidValue, "INVALID_VALUE"},
		{"hexadecimal", heat, ok, request("0x15", ""), ErrInvalidValue, "INVALID_VALUE"},
		{"leading plus", heat, ok, request("+2", ""), ErrInvalidValue, "INVALID_VALUE"},
		{"long exponent", heat, ok, request("1e1000", ""), ErrInvalidValue, "INVALID_VALUE"},
		{"string flag", heat, ok, request("2", `"true"`), ErrInvalidValue, "INVALID_VALUE"},
		{"numeric flag", heat, ok, request("2", "1"), ErrInvalidValue, "INVALID_VALUE"},
		{"null flag", heat, ok, request("2", "null"), ErrInvalidValue, "INVALID_VALUE"},
		{"capitalized flag", heat, ok, request("2", "True"), ErrInvalidValue, "INVALID_VALUE"},
		{"sensor write", air, ok, absolute("21"), device.ErrInvalidAction, "INVALID_ACTION"},
		{"on_off", heat, ok, Request{"devices.capabilities.on_off", "on", json.RawMessage("true"), nil}, device.ErrInvalidAction, "INVALID_ACTION"},
		{"mode", heat, ok, Request{"devices.capabilities.mode", "thermostat", json.RawMessage(`"heat"`), nil}, device.ErrInvalidAction, "INVALID_ACTION"},
		{"humidity target", heat, ok, Request{rangeCapability, "humidity", json.RawMessage("45"), nil}, device.ErrInvalidAction, "INVALID_ACTION"},
		{"action before value", heat, ok, Request{rangeCapability, "brightness", json.RawMessage(`"x"`), nil}, device.ErrInvalidAction, "INVALID_ACTION"},
		{"value before state", heat, fixture(t, "unavailable"), request(`"x"`, ""), ErrInvalidValue, "INVALID_VALUE"},
		{"off", heat, fixture(t, "off"), absolute("21"), ErrOff, "DEVICE_OFF"},
		{"off relative", heat, fixture(t, "off"), relative("2"), ErrOff, "DEVICE_OFF"},
		{"heat_cool", heat, fixture(t, "heat_cool"), absolute("21"), ErrMode, "INVALID_ACTION"},
		{"range target only", heat, fixture(t, "range_only"), absolute("21"), ErrMode, "INVALID_ACTION"},
		{"range only with numeric target", heat, with(ok, "supported_features", "386"), absolute("22"), ErrMode, "INVALID_ACTION"},
		{"missing features", heat, with(ok, "supported_features", ""), absolute("22"), ErrMetadata, "INTERNAL_ERROR"},
		{"no writable modes", heat, with(ok, "hvac_modes", `["off","auto"]`), absolute("22"), ErrMode, "INVALID_ACTION"},
		{"heat_cool mode", heat, state("heat_cool"), absolute("21"), ErrMode, "INVALID_ACTION"},
		{"low target", heat, with(ok, "target_temp_low", "19"), absolute("21"), ErrMode, "INVALID_ACTION"},
		{"high target", heat, with(ok, "target_temp_high", "23"), absolute("21"), ErrMode, "INVALID_ACTION"},
		{"unavailable", heat, fixture(t, "unavailable"), absolute("21"), ErrUnavailable, "DEVICE_UNREACHABLE"},
		{"unknown", heat, state("unknown"), absolute("21"), ErrUnavailable, "DEVICE_UNREACHABLE"},
		{"missing entity", heat, Snapshot{Current: true, Confirmed: true, Unit: "°C"}, absolute("21"), ErrUnavailable, "DEVICE_UNREACHABLE"},
		{"previous connection", heat, old, absolute("21"), ErrUnavailable, "DEVICE_UNREACHABLE"},
		{"stale relative", heat, stale, relative("2"), ErrUnconfirmed, "DEVICE_UNREACHABLE"},
		{"missing target", heat, target(ok, ""), absolute("21"), ErrUnconfirmed, "DEVICE_UNREACHABLE"},
		{"missing target relative", heat, target(ok, ""), relative("2"), ErrUnconfirmed, "DEVICE_UNREACHABLE"},
		{"null target absolute", heat, target(ok, "null"), absolute("21"), ErrUnconfirmed, "DEVICE_UNREACHABLE"},
		{"malformed target absolute", heat, target(ok, `"21"`), absolute("21"), ErrUnconfirmed, "DEVICE_UNREACHABLE"},
		{"null target relative", heat, target(ok, "null"), relative("2"), ErrUnconfirmed, "DEVICE_UNREACHABLE"},
		{"malformed target relative", heat, target(ok, `"21"`), relative("2"), ErrUnconfirmed, "DEVICE_UNREACHABLE"},
		{"missing step", heat, fixture(t, "no_step"), absolute("21"), ErrMetadata, "INTERNAL_ERROR"},
		{"missing limits", heat, with(ok, "max_temp", ""), absolute("21"), ErrMetadata, "INTERNAL_ERROR"},
		{"incompatible override", studio, with(ok, "target_temp_step", "0.2"), absolute("21"), ErrMetadata, "INTERNAL_ERROR"},
		{"conflicting temperature unit", heat, with(ok, "temperature_unit", `"°F"`), absolute("21"), ErrMetadata, "INTERNAL_ERROR"},
		{"fahrenheit", heat, func() Snapshot { s := ok; s.Unit = "°F"; return s }(), absolute("70"), ErrMetadata, "INTERNAL_ERROR"},
		{"corrupt approval", heat, ok, absolute("21"), ErrApproval, "INTERNAL_ERROR"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			last := Approval{}
			if tc.err == ErrApproval {
				_, l, _ := tc.d.Thermostat()
				last = Approval{l, rng("17", "23", "0")}
			}
			p, err := Prepare(tc.d, last, tc.s, tc.r)
			if !errors.Is(err, tc.err) || Code(err) != tc.code || p.Write != nil || p.Target != "" || p.NoOp() {
				t.Fatalf("got %v, %v (%s); want %v (%s)", p, err, Code(err), tc.err, tc.code)
			}
		})
	}

	// A device-verified step replaces a missing HA step.
	p, err := Prepare(studio, Approval{}, target(fixture(t, "no_step"), "20"), absolute("21.3"))
	if err != nil || p.Write == nil || p.Write.Temperature != "21.5" || p.Write.EntityID != "climate.zone_7" {
		t.Errorf("override: %v, %v", p, err)
	}
}

// TestMixedBatch plans every capability of a structurally valid batch
// independently: invalid entries fail alone and only configured writers
// produce a write.
func TestMixedBatch(t *testing.T) {
	devices := examples(t, "household")
	devices = append(devices, config.Device{
		ID: "bedroom-heat", Type: config.Thermostat, Name: "Bedroom heating", Room: "Bedroom",
		Entity: "climate.bedroom", Min: "17", Max: "22",
	})
	r, err := device.Compile(devices)
	if err != nil {
		t.Fatal(err)
	}
	live := fixture(t, "heat")
	batch := []struct {
		id   string
		r    Request
		want string // write target or error code
	}{
		{"living-heat", relative("2"), "climate.living_room=23"},
		{"removed-heat", absolute("21"), "DEVICE_NOT_FOUND"},
		{"living-air", absolute("21"), "INVALID_ACTION"},
		{"bedroom-heat", absolute(`"warm"`), "INVALID_VALUE"},
		{"bedroom-heat", Request{"devices.capabilities.on_off", "on", json.RawMessage("true"), nil}, "INVALID_ACTION"},
		{"bedroom-heat", absolute("25"), "climate.bedroom=22"},
	}
	for i, b := range batch {
		got := func() string {
			d, err := r.Lookup(b.id)
			if err != nil {
				return Code(err)
			}
			p, err := Prepare(d, Approval{}, live, b.r)
			if err != nil {
				return Code(err)
			}
			return p.Write.EntityID + "=" + string(p.Write.Temperature)
		}()
		if got != b.want {
			t.Errorf("entry %d (%s): %s, want %s", i, b.id, got, b.want)
		}
	}
}

func TestCode(t *testing.T) {
	for err, want := range map[error]string{
		device.ErrNotFound:      "DEVICE_NOT_FOUND",
		device.ErrInvalidAction: "INVALID_ACTION",
		ErrMode:                 "INVALID_ACTION",
		ErrInvalidValue:         "INVALID_VALUE",
		ErrOff:                  "DEVICE_OFF",
		ErrUnavailable:          "DEVICE_UNREACHABLE",
		ErrUnconfirmed:          "DEVICE_UNREACHABLE",
		fmt.Errorf("device x: %w", ErrUnavailable): "DEVICE_UNREACHABLE",
		fmt.Errorf("%w: step", ErrMetadata):        "INTERNAL_ERROR",
		ErrLimits:                                  "INTERNAL_ERROR",
		ErrApproval:                                "INTERNAL_ERROR",
		errors.New("unexpected"):                   "INTERNAL_ERROR",
	} {
		if got := Code(err); got != want {
			t.Errorf("Code(%v) = %s, want %s", err, got, want)
		}
	}
}

// TestPreparedInputsUnchanged checks that planning never mutates its inputs.
func TestPreparedInputsUnchanged(t *testing.T) {
	heat := lookup(t, load(t, "household"), "living-heat")
	s := fixture(t, "heat")
	before, _ := json.Marshal(s.Attributes)
	last := Approval{limits("16", "24", ""), rng("17", "23", "0.5")}
	r := relative("1")
	for range 3 {
		if p, err := Prepare(heat, last, s, r); err != nil || p.Target != "22" {
			t.Fatalf("%v, %v", p, err)
		}
	}
	if after, _ := json.Marshal(s.Attributes); string(after) != string(before) || string(r.Value) != "1" {
		t.Error("inputs changed")
	}
	if last != (Approval{limits("16", "24", ""), rng("17", "23", "0.5")}) {
		t.Error("approval changed")
	}
}

func TestWriteForPreciseTarget(t *testing.T) {
	d := lookup(t, load(t, "household"), "living-heat")
	s := with(fixture(t, "heat"), "target_temp_step", "0.00000000000001")
	const target = "20.00000000000001"
	p, err := Prepare(d, Approval{}, s, absolute(target))
	if err != nil {
		t.Fatal(err)
	}
	if w, ok := p.WriteFor(d); !ok || w.Temperature != target {
		t.Errorf("precise write = %+v, %v", w, ok)
	}
}

func TestReportsTarget(t *testing.T) {
	s := fixture(t, "heat")
	for _, raw := range []string{"21", "21.00", "2.1e1"} {
		if !target(s, raw).ReportsTarget("21") {
			t.Errorf("rejected equivalent target %s", raw)
		}
	}
	for _, observed := range []Snapshot{
		target(s, "21.000000000000001"), target(s, `"21"`), target(s, "null"),
		target(s, "1e999"), with(s, "temperature_unit", `"°F"`),
		with(s, "target_temp_low", "20"), {State: "unavailable", Attributes: s.Attributes},
	} {
		if observed.ReportsTarget("21") {
			t.Error("accepted incompatible target")
		}
	}
}

func TestRecheckPlan(t *testing.T) {
	d := lookup(t, load(t, "household"), "living-heat")
	s := fixture(t, "heat")
	for _, r := range []Request{relative("2"), absolute("21")} {
		p, err := Prepare(d, Approval{}, s, r)
		if err != nil || p.Recheck(d, s) != nil {
			t.Fatalf("rejected original plan: %v", err)
		}
		if err := p.Recheck(d, target(s, "20")); err != ErrUnconfirmed {
			t.Fatalf("rechecked with changed target: %v", err)
		}
		uncertain := s
		uncertain.Confirmed = false
		if err := p.Recheck(d, uncertain); err != ErrUnconfirmed {
			t.Fatalf("rechecked with uncertain target: %v", err)
		}
	}
}

func TestCheckDispatchedTarget(t *testing.T) {
	d := lookup(t, load(t, "household"), "living-heat")
	s := fixture(t, "heat")
	p, err := Prepare(d, Approval{}, s, relative("1.5"))
	if err != nil || p.Target != "22.5" {
		t.Fatal(p.Target, err)
	}
	for _, tc := range []struct {
		name string
		live Snapshot
		want error
	}{
		{"already applied", target(s, "22.5"), nil},
		{"still permitted", with(s, "max_temp", "22.5"), nil},
		{"above new limit", with(s, "max_temp", "22"), ErrUnconfirmed},
		{"no longer on grid", with(s, "target_temp_step", "1"), ErrUnconfirmed},
		{"dual target", with(s, "target_temp_high", "23"), ErrMode},
		{"off", fixture(t, "off"), ErrUnavailable},
	} {
		a, err := p.CheckTarget(tc.live)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
		if tc.name == "above new limit" && a.Range.Max != "22" {
			t.Errorf("lost narrower approval on failure: %+v", a)
		}
	}
}
