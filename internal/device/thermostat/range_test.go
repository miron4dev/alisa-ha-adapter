package thermostat

import (
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"go.yaml.in/yaml/v3"
)

// fixture decodes a synthetic HA state in the shape of GET
// /api/states/{entity_id}, marked current and confirmed in °C.
func fixture(t *testing.T, name string) Snapshot {
	t.Helper()
	data, err := os.ReadFile("testdata/states.json")
	if err != nil {
		t.Fatal(err)
	}
	var states map[string]struct {
		State      string                     `json:"state"`
		Attributes map[string]json.RawMessage `json:"attributes"`
	}
	if err := json.Unmarshal(data, &states); err != nil {
		t.Fatal(err)
	}
	st, ok := states[name]
	if !ok {
		t.Fatalf("no fixture %s", name)
	}
	return Snapshot{Current: true, Confirmed: true, Unit: "°C", State: st.State, Attributes: st.Attributes}
}

// with returns a copy of s with attributes set to raw JSON values. An empty
// value removes the attribute.
func with(s Snapshot, kv ...string) Snapshot {
	s.Attributes = maps.Clone(s.Attributes)
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == "" {
			delete(s.Attributes, kv[i])
		} else {
			s.Attributes[kv[i]] = json.RawMessage(kv[i+1])
		}
	}
	return s
}

// examples reads only the device list of an example configuration. The
// config package owns strict parsing.
func examples(t *testing.T, name string) []config.Device {
	t.Helper()
	data, err := os.ReadFile("../../../examples/" + name + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Devices []config.Device }
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Devices
}

// load compiles the devices of an example configuration.
func load(t *testing.T, name string) *device.Registry {
	t.Helper()
	r, err := device.Compile(examples(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func lookup(t *testing.T, r *device.Registry, id string) *device.Device {
	t.Helper()
	d, err := r.Lookup(id)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func limits(min, max, step string) device.Limits {
	return device.Limits{Min: min, Max: max, Step: step}
}

func rng(min, max, precision string) device.Range {
	return device.Range{Min: min, Max: max, Precision: precision}
}

func TestEvaluate(t *testing.T) {
	heat := fixture(t, "heat") // HA 5–25 °C at step 0.5.
	noStep := fixture(t, "no_step")
	household := limits("16", "24", "")
	unit := func(u string) Snapshot { s := heat; s.Unit = u; return s }
	state := func(st string) Snapshot { s := heat; s.State = st; return s }
	for _, tc := range []struct {
		name   string
		limits device.Limits
		s      Snapshot
		want   device.Range
		err    error
	}{
		{"HA wider", household, heat, rng("16", "24", "0.5"), nil},
		{"HA narrower", household, with(heat, "min_temp", "17", "max_temp", "23"), rng("17", "23", "0.5"), nil},
		{"off-grid approval", limits("16.2", "23.8", ""), heat, rng("16.5", "23.5", "0.5"), nil},
		{"off-grid HA", household, with(heat, "min_temp", "16.3", "max_temp", "23.9"), rng("16.5", "23.5", "0.5"), nil},
		{"float noise", limits("5", "25", ""), with(heat, "min_temp", "7.000000000000001", "max_temp", "24.999999999999996"), rng("7.5", "24.5", "0.5"), nil},
		{"tenths", household, with(heat, "target_temp_step", "0.1"), rng("16", "24", "0.1"), nil},
		{"quarters", limits("16.1", "23.9", ""), with(heat, "target_temp_step", "0.25"), rng("16.25", "23.75", "0.25"), nil},
		{"whole degrees", limits("16.5", "23.5", ""), with(heat, "target_temp_step", "1.0"), rng("17", "23", "1"), nil},
		{"exponents", household, with(heat, "min_temp", "1.7e1", "target_temp_step", "5E-1"), rng("17", "24", "0.5"), nil},
		{"below zero", limits("-5", "5", ""), with(heat, "min_temp", "-10"), rng("-5", "5", "0.5"), nil},
		{"two setpoints", limits("16", "16.5", ""), heat, rng("16", "16.5", "0.5"), nil},
		{"off", household, fixture(t, "off"), rng("16", "24", "0.5"), nil},
		{"single and range supported", household, with(heat, "supported_features", "387", "target_temp_low", "null", "target_temp_high", "null"), rng("16", "24", "0.5"), nil},
		{"range only while off", household, with(fixture(t, "off"), "supported_features", "386", "target_temp_low", "null", "target_temp_high", "null"), device.Range{}, ErrMode},
		{"no target supported", household, with(heat, "supported_features", "0"), device.Range{}, ErrMode},
		{"missing features", household, with(heat, "supported_features", ""), device.Range{}, ErrMetadata},
		{"null features", household, with(heat, "supported_features", "null"), device.Range{}, ErrMetadata},
		{"negative features", household, with(heat, "supported_features", "-1"), device.Range{}, ErrMetadata},
		{"string features", household, with(heat, "supported_features", `"385"`), device.Range{}, ErrMetadata},
		{"declared Celsius", household, with(heat, "temperature_unit", `"°C"`), rng("16", "24", "0.5"), nil},
		{"conflicting unit", household, with(heat, "temperature_unit", `"°F"`), device.Range{}, ErrMetadata},
		{"invalid unit", household, with(heat, "temperature_unit", "null"), device.Range{}, ErrMetadata},
		{"dual mode", household, fixture(t, "heat_cool"), device.Range{}, ErrMode},
		{"range only", household, fixture(t, "range_only"), device.Range{}, ErrMode},
		{"override coarsens", limits("16", "24", "1"), heat, rng("16", "24", "1"), nil},
		{"override equal", limits("16", "24", "0.5"), heat, rng("16", "24", "0.5"), nil},
		{"override aligns", limits("16.5", "23.5", "1"), heat, rng("17", "23", "1"), nil},
		{"override for missing step", limits("17", "23", "0.5"), noStep, rng("17", "23", "0.5"), nil},
		{"override for null step", limits("16", "24", "0.5"), with(heat, "target_temp_step", "null"), rng("16", "24", "0.5"), nil},

		{"missing step", household, noStep, device.Range{}, ErrMetadata},
		{"null step", household, with(heat, "target_temp_step", "null"), device.Range{}, ErrMetadata},
		{"zero step", limits("16", "24", "0.5"), with(heat, "target_temp_step", "0"), device.Range{}, ErrMetadata},
		{"negative step", limits("16", "24", "0.5"), with(heat, "target_temp_step", "-0.5"), device.Range{}, ErrMetadata},
		{"string step", household, with(heat, "target_temp_step", `"0.5"`), device.Range{}, ErrMetadata},
		{"override finer", limits("16", "24", "0.25"), heat, device.Range{}, ErrMetadata},
		{"override not a multiple", limits("16", "24", "0.75"), heat, device.Range{}, ErrMetadata},
		{"missing min_temp", household, with(heat, "min_temp", ""), device.Range{}, ErrMetadata},
		{"null max_temp", household, with(heat, "max_temp", "null"), device.Range{}, ErrMetadata},
		{"string min_temp", household, with(heat, "min_temp", `"5"`), device.Range{}, ErrMetadata},
		{"boolean max_temp", household, with(heat, "max_temp", "true"), device.Range{}, ErrMetadata},
		{"long exponent", household, with(heat, "max_temp", "1e1000"), device.Range{}, ErrMetadata},
		{"disjoint", household, with(heat, "min_temp", "25", "max_temp", "30"), device.Range{}, ErrMetadata},
		{"inverted HA", household, with(heat, "min_temp", "25", "max_temp", "5"), device.Range{}, ErrMetadata},
		{"one setpoint", limits("16", "16.4", ""), heat, device.Range{}, ErrMetadata},
		{"too long", household, with(heat, "target_temp_step", "0.3333333333333333"), device.Range{}, ErrMetadata},
		{"fahrenheit", household, unit("°F"), device.Range{}, ErrMetadata},
		{"missing unit", household, unit(""), device.Range{}, ErrMetadata},
		{"unavailable", household, fixture(t, "unavailable"), device.Range{}, ErrUnavailable},
		{"unknown", household, state("unknown"), device.Range{}, ErrUnavailable},
		{"missing entity", household, Snapshot{Current: true, Unit: "°C"}, device.Range{}, ErrUnavailable},
		{"not current", household, func() Snapshot { s := heat; s.Current = false; return s }(), device.Range{}, ErrUnavailable},
		{"missing min", limits("", "24", ""), heat, device.Range{}, ErrLimits},
		{"missing max", limits("16", "", ""), heat, device.Range{}, ErrLimits},
		{"equal limits", limits("16", "16", ""), heat, device.Range{}, ErrLimits},
		{"inverted limits", limits("24", "16", ""), heat, device.Range{}, ErrLimits},
		{"zero override", limits("16", "24", "0"), heat, device.Range{}, ErrLimits},
		{"exponent limit", limits("1.6e1", "24", ""), heat, device.Range{}, ErrLimits},
		{"word limit", limits("16", "Inf", ""), heat, device.Range{}, ErrLimits},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, err := Evaluate(tc.limits, Approval{}, tc.s)
			if tc.err != nil {
				if !errors.Is(err, tc.err) || a != (Approval{}) {
					t.Fatalf("got %v, %v; want %v", a, err, tc.err)
				}
				return
			}
			if err != nil || a != (Approval{tc.limits, tc.want}) {
				t.Fatalf("got %v, %v; want %v", a, err, tc.want)
			}
			if again, err := Evaluate(tc.limits, a, tc.s); err != nil || again != a {
				t.Errorf("not idempotent: %v, %v", again, err)
			}
		})
	}
}

// TestApproval narrows the last approval at once and never widens or
// refines it without a revised configuration.
func TestApproval(t *testing.T) {
	heat := fixture(t, "heat")
	household := limits("16", "24", "")
	narrowed := Approval{household, rng("17", "23", "0.5")}
	offGrid := Approval{household, rng("16.5", "23.5", "0.5")}
	for _, tc := range []struct {
		name string
		last Approval
		s    Snapshot
		want device.Range
		err  error
	}{
		{"HA wider", narrowed, heat, rng("17", "23", "0.5"), nil},
		{"HA narrower", narrowed, with(heat, "min_temp", "18", "max_temp", "22.7"), rng("18", "22.5", "0.5"), nil},
		{"HA finer", narrowed, with(heat, "target_temp_step", "0.1"), rng("17", "23", "0.5"), nil},
		{"HA coarser", offGrid, with(heat, "target_temp_step", "1"), rng("17", "23", "1"), nil},
		{"HA incompatible", narrowed, with(heat, "target_temp_step", "0.3"), device.Range{}, ErrMetadata},
		{"HA disjoint", narrowed, with(heat, "min_temp", "24", "max_temp", "30"), device.Range{}, ErrMetadata},
		{"HA one setpoint", narrowed, with(heat, "min_temp", "23"), device.Range{}, ErrMetadata},
		{"HA missing step", narrowed, with(heat, "target_temp_step", ""), device.Range{}, ErrMetadata},
		{"HA unavailable", narrowed, fixture(t, "unavailable"), device.Range{}, ErrUnavailable},
		{"zero step", Approval{household, rng("17", "23", "0")}, heat, device.Range{}, ErrApproval},
		{"inverted", Approval{household, rng("23", "17", "0.5")}, heat, device.Range{}, ErrApproval},
		{"single setpoint", Approval{household, rng("17", "17", "0.5")}, heat, device.Range{}, ErrApproval},
		{"off-grid", Approval{household, rng("17.2", "23", "0.5")}, heat, device.Range{}, ErrApproval},
		{"exponent", Approval{household, rng("17", "23", "5E-1")}, heat, device.Range{}, ErrApproval},
		{"too long", Approval{household, rng("17", "23", "0.30000000000000004")}, heat, device.Range{}, ErrApproval},
		{"empty range", Approval{Limits: household}, heat, device.Range{}, ErrApproval},
		{"outside approval", Approval{household, rng("15", "24", "0.5")}, heat, device.Range{}, ErrApproval},
		{"missing saved limits", Approval{Range: narrowed.Range}, heat, device.Range{}, ErrApproval},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, err := Evaluate(household, tc.last, tc.s)
			if tc.err != nil {
				// The last approval still applies: discovery keeps it and writes stop.
				if !errors.Is(err, tc.err) || a != tc.last {
					t.Fatalf("got %v, %v; want %v", a, err, tc.err)
				}
				return
			}
			if err != nil || a != (Approval{household, tc.want}) {
				t.Fatalf("got %v, %v; want %v", a, err, tc.want)
			}
		})
	}

	// Revised bounds or step approve a new range, even a wider or finer one.
	for _, revised := range []device.Limits{limits("16", "24", "0.5"), limits("15", "24", ""), limits("16", "24.5", "")} {
		a, err := Evaluate(revised, narrowed, heat)
		want := rng(revised.Min, revised.Max, "0.5")
		if err != nil || a != (Approval{revised, want}) {
			t.Errorf("revised %v: %v, %v", revised, a, err)
		}
		// Until live metadata validates it, a revision has no descriptor.
		if a, err := Evaluate(revised, narrowed, fixture(t, "unavailable")); !errors.Is(err, ErrUnavailable) || a != (Approval{}) {
			t.Errorf("revised %v during an outage: %v, %v", revised, a, err)
		}
	}
	// A corrupt approval under older limits is replaced, not trusted.
	if a, err := Evaluate(household, Approval{limits("16", "25", ""), rng("1", "1", "0")}, heat); err != nil || a.Range != rng("16", "24", "0.5") {
		t.Errorf("stale corrupt approval: %v, %v", a, err)
	}
}

func TestFormattingDoesNotApproveWidening(t *testing.T) {
	r := load(t, "household")
	d := lookup(t, r, "living-heat")
	_, current, _ := d.Thermostat()
	last := Approval{limits("16.00", "24.0", ""), rng("17", "23", "1")}
	got, err := Evaluate(current, last, fixture(t, "heat"))
	if err != nil || got != (Approval{current, last.Range}) {
		t.Errorf("reformatted approval: %v, %v", got, err)
	}
	// Rejected requests return the configured form too, so that the approval
	// compares equal to later plans and retained restrictions.
	if got, err := Evaluate(current, last, fixture(t, "unavailable")); !errors.Is(err, ErrUnavailable) || got != (Approval{current, last.Range}) {
		t.Errorf("reformatted approval during an outage: %v, %v", got, err)
	}
	if rg, ok := Ranges(r, map[string]Approval{d.ID(): last})(d.ID()); !ok || rg != last.Range {
		t.Errorf("lost descriptor during outage: %v, %t", rg, ok)
	}
	last.Limits.Step = "1.0"
	current.Step = "1"
	got, err = Evaluate(current, last, fixture(t, "heat"))
	if err != nil || got.Range != last.Range {
		t.Errorf("reformatted step: %v, %v", got, err)
	}
}

func TestValidate(t *testing.T) {
	household := limits("16", "24", "")
	approved := Approval{household, rng("17", "23", "0.5")}
	for _, tc := range []struct {
		name    string
		a, want Approval
		err     error
	}{
		{"canonical", approved, approved, nil},
		{"reformatted", Approval{limits("16.00", "24.0", ""), rng("17.0", "23", "0.50")}, approved, nil},
		{"absent", Approval{}, Approval{}, nil},
		{"revised limits", Approval{limits("15", "24", ""), approved.Range}, Approval{}, nil},
		{"outside limits", Approval{household, rng("15", "23", "0.5")}, Approval{}, ErrApproval},
		{"zero step", Approval{household, rng("17", "23", "0")}, Approval{}, ErrApproval},
		{"missing limits", Approval{Range: approved.Range}, Approval{}, ErrApproval},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := tc.a.Validate(household); !errors.Is(err, tc.err) || got != tc.want {
				t.Fatalf("got %+v, %v", got, err)
			}
		})
	}
	if _, err := approved.Validate(limits("24", "16", "")); !errors.Is(err, ErrLimits) {
		t.Errorf("accepted invalid configured limits: %v", err)
	}
}

func TestPersistedStepMatchesOverride(t *testing.T) {
	l := limits("16", "24", "1")
	last := Approval{l, rng("17", "23", "0.5")}
	if _, err := Evaluate(l, last, fixture(t, "heat")); !errors.Is(err, ErrApproval) {
		t.Errorf("accepted a finer persisted step: %v", err)
	}
}

// TestB15Range follows B15: HA 5–25 °C at step 0.5 with approval 16–24,
// then HA tightens to 17–23, widens again and the adapter restarts.
func TestB15Range(t *testing.T) {
	r := load(t, "household")
	heat := lookup(t, r, "living-heat")
	_, household, _ := heat.Thermostat()
	wide := fixture(t, "heat")
	narrow := with(wide, "min_temp", "17", "max_temp", "23")
	approvals := map[string]Approval{}
	var last Approval
	discover := func() string {
		t.Helper()
		out, err := r.Discovery("example-42", Ranges(r, approvals))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Payload struct{ Devices []device.Descriptor }
		}
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatal(err)
		}
		v := doc.Payload.Devices[0].Capabilities[0].Parameters.Range
		return v.Min.String() + "–" + v.Max.String() + "/" + v.Precision.String()
	}
	write := func(s Snapshot, value string) string {
		t.Helper()
		p, err := Prepare(heat, last, s, Request{"devices.capabilities.range", "temperature", json.RawMessage(value), nil})
		if err != nil || p.NoOp() {
			t.Fatalf("write %s: %v, %v", value, p, err)
		}
		return string(p.Write.Temperature)
	}
	step := func(name string, s Snapshot, wantRange, wantLow, wantHigh string) {
		t.Helper()
		var err error
		if last, err = Evaluate(household, last, s); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		approvals["living-heat"] = last
		if got := discover(); got != wantRange {
			t.Errorf("%s: discovery %s, want %s", name, got, wantRange)
		}
		if lo, hi := write(s, "0"), write(s, "100"); lo != wantLow || hi != wantHigh {
			t.Errorf("%s: writes clamp to %s and %s, want %s and %s", name, lo, hi, wantLow, wantHigh)
		}
	}

	if _, err := r.Discovery("example-42", Ranges(r, approvals)); !errors.Is(err, device.ErrNoDescriptor) {
		t.Fatalf("discovery before validation: %v", err)
	}
	step("initial", wide, "16–24/0.5", "16", "24")
	step("tightened", narrow, "17–23/0.5", "17", "23")
	step("widened", wide, "17–23/0.5", "17", "23")

	// Restart: the approval survives persistence as JSON.
	data, err := json.Marshal(last)
	if err != nil {
		t.Fatal(err)
	}
	last = Approval{}
	if err := json.Unmarshal(data, &last); err != nil {
		t.Fatal(err)
	}
	step("restarted", wide, "17–23/0.5", "17", "23")

	// An outage keeps the last validated descriptor and blocks writes.
	if a, err := Evaluate(household, last, fixture(t, "unavailable")); !errors.Is(err, ErrUnavailable) || a != last {
		t.Errorf("outage: %v, %v", a, err)
	}
	if got := discover(); got != "17–23/0.5" {
		t.Errorf("outage discovery %s", got)
	}

	// Replacing the entity behind the same bounds keeps the restriction,
	// and writes go only to the replacement.
	replaced := examples(t, "household")
	replaced[0].Entity = "climate.replacement"
	r2, err := device.Compile(replaced)
	if err != nil {
		t.Fatal(err)
	}
	r, heat = r2, lookup(t, r2, "living-heat")
	step("replaced", wide, "17–23/0.5", "17", "23")
	if p, _ := Prepare(heat, last, wide, Request{"devices.capabilities.range", "temperature", json.RawMessage("22"), nil}); p.Write.EntityID != "climate.replacement" {
		t.Errorf("replacement writes to %s", p.Write.EntityID)
	}

	// Removing either approved bound fails validation.
	for _, edit := range []func(*config.Device){func(d *config.Device) { d.Min = "" }, func(d *config.Device) { d.Max = "" }} {
		devices := examples(t, "household")
		edit(&devices[0])
		if _, err := device.Compile(devices); err == nil {
			t.Error("compiled without an approved bound")
		}
	}

	// Explicit approval: deploying a revised step widens to the new intersection.
	revised := examples(t, "household")
	revised[0].Step = "0.5"
	if r, err = device.Compile(revised); err != nil {
		t.Fatal(err)
	}
	heat = lookup(t, r, "living-heat")
	_, household, _ = heat.Thermostat()
	// The persisted approval belongs to the old limits, so discovery waits
	// for live metadata to validate the new range instead of serving it.
	if _, err := r.Discovery("example-42", Ranges(r, approvals)); !errors.Is(err, device.ErrNoDescriptor) {
		t.Errorf("revision served the old approval: %v", err)
	}
	step("approved", wide, "16–24/0.5", "16", "24")
}

func TestRanges(t *testing.T) {
	r := load(t, "household")
	_, household, _ := lookup(t, r, "living-heat").Thermostat()
	valid := Approval{household, rng("17", "23", "0.5")}
	for _, tc := range []struct {
		name      string
		approvals map[string]Approval
		id        string
		want      bool
	}{
		{"current limits", map[string]Approval{"living-heat": valid}, "living-heat", true},
		{"missing", map[string]Approval{}, "living-heat", false},
		{"nil map", nil, "living-heat", false},
		{"older limits", map[string]Approval{"living-heat": {limits("16", "25", ""), valid.Range}}, "living-heat", false},
		{"zero range", map[string]Approval{"living-heat": {Limits: household}}, "living-heat", false},
		{"off grid", map[string]Approval{"living-heat": {household, rng("16.1", "23", "0.5")}}, "living-heat", false},
		{"outside approval", map[string]Approval{"living-heat": {household, rng("15", "25", "0.5")}}, "living-heat", false},
		{"sensor", map[string]Approval{"living-air": valid}, "living-air", false},
		{"unknown", map[string]Approval{"other": valid}, "other", false},
	} {
		got, ok := Ranges(r, tc.approvals)(tc.id)
		if ok != tc.want || ok && got != valid.Range {
			t.Errorf("%s: %v, %v", tc.name, got, ok)
		}
	}
}

func TestDecimal(t *testing.T) {
	for _, tc := range []struct {
		num, den int64
		want     string
	}{
		{0, 1, "0"}, {23, 1, "23"}, {-5, 1, "-5"}, {1, 2, "0.5"}, {41, 2, "20.5"}, {-1, 4, "-0.25"},
		{1, 8, "0.125"}, {1, 10, "0.1"}, {7, 20, "0.35"}, {1, 1000, "0.001"}, {3, 16, "0.1875"}, {1, 3125, "0.00032"},
	} {
		if got := decimal(big.NewRat(tc.num, tc.den)); got != tc.want {
			t.Errorf("%d/%d = %s, want %s", tc.num, tc.den, got, tc.want)
		}
	}
	for _, s := range []string{"0", "21", "-0.5", "1e3", "1.5E-2", "2e+1", "1e308", "1e-999"} {
		if _, ok := parse([]byte(s)); !ok {
			t.Errorf("parse(%q) failed", s)
		}
	}
	for _, s := range []string{"", " 1", "1 ", "+1", "01", "1.", ".5", "0x10", "1/2", "NaN", "Inf", "-", "1e", "1e999", "1e1000", `"1"`, "null", "true"} {
		if _, ok := parse([]byte(s)); ok {
			t.Errorf("parse(%q) succeeded", s)
		}
	}
}

func TestThermostatNumberLimit(t *testing.T) {
	heat := fixture(t, "heat")
	household := limits("16", "24", "")
	for name, value := range map[string]string{
		"min_temp": "5.", "max_temp": "25.", "target_temp_step": "0.5", "temperature": "21.",
	} {
		t.Run(name, func(t *testing.T) {
			// Extra trailing zeros change only the input length, not the grid.
			atLimit := value + strings.Repeat("0", 64-len(value))
			if _, err := Preview(household, with(heat, name, atLimit)); err != nil {
				t.Fatalf("64 bytes: %v", err)
			}
			for _, raw := range []string{atLimit + "0", value + strings.Repeat("0", 256)} {
				if got, err := Preview(household, with(heat, name, raw)); err == nil || got != (device.Range{}) {
					t.Errorf("accepted %d bytes", len(raw))
				}
			}
		})
	}
}

func TestStepDiagnostics(t *testing.T) {
	heat := fixture(t, "heat")
	household := limits("16", "24", "")
	last := Approval{household, rng("16", "24", "0.5")}
	for _, tc := range []struct {
		step   string
		limits device.Limits
		last   Approval
	}{
		{"1e308", household, Approval{}},
		{"3e-999", household, last},
		{"3e-999", limits("16", "24", "0.5"), Approval{}},
		{"0." + strings.Repeat("3", 256), limits("16", "24", "0.5"), Approval{}},
	} {
		a, err := Evaluate(tc.limits, tc.last, with(heat, "target_temp_step", tc.step))
		if !errors.Is(err, ErrMetadata) || a != tc.last {
			t.Fatal("expected metadata error preserving the old approval")
		}
		if len(err.Error()) > 160 || strings.Contains(err.Error(), tc.step) {
			t.Errorf("diagnostic exposed a step or exceeded 160 bytes (length %d)", len(err.Error()))
		}
	}
}

func TestPreview(t *testing.T) {
	heat := fixture(t, "heat")
	off := fixture(t, "off")
	heat.Current = false // A REST observation is never a synchronized stream.
	limits := limits("16", "24", "")
	full := rng("16", "24", "0.5")
	offline := with(heat, "min_temp", "17", "max_temp", "23", "temperature", "")
	offline.State = "unavailable"
	auto := heat
	auto.State = "auto"
	for _, tc := range []struct {
		name string
		s    Snapshot
		want device.Range
		err  error
	}{
		{"active", heat, full, nil},
		{"off", off, full, nil},
		{"off with cooling", with(off, "hvac_modes", `["off","auto","cool"]`), full, nil},
		{"off with auto only", with(off, "hvac_modes", `["off","auto"]`), device.Range{}, ErrMode},
		{"empty modes", with(off, "hvac_modes", `[]`), device.Range{}, ErrMode},
		{"missing modes", with(off, "hvac_modes", ""), device.Range{}, ErrMetadata},
		{"null modes", with(off, "hvac_modes", "null"), device.Range{}, ErrMetadata},
		{"malformed modes", with(off, "hvac_modes", `"heat"`), device.Range{}, ErrMetadata},
		{"invalid mode entry", with(off, "hvac_modes", `["heat",null]`), device.Range{}, ErrMetadata},
		{"unsupported outage", with(offline, "hvac_modes", `["heat_cool","off"]`), device.Range{}, ErrMode},
		{"unsupported", auto, device.Range{}, ErrMode},
		{"dual", fixture(t, "heat_cool"), device.Range{}, ErrMode},
		{"no target", with(heat, "temperature", "null"), device.Range{}, ErrUnconfirmed},
		{"verified outage", offline, rng("17", "23", "0.5"), ErrUnavailable},
		{"unverified outage", fixture(t, "unavailable"), device.Range{}, ErrMetadata},
		{"missing support", with(offline, "supported_features", ""), device.Range{}, ErrMetadata},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Preview(limits, tc.s)
			if got != tc.want || !errors.Is(err, tc.err) {
				t.Fatalf("preview = %v, %v, want %v, %v", got, err, tc.want, tc.err)
			}
		})
	}
	if a, err := Evaluate(limits, Approval{}, offline); err != ErrUnavailable || a != (Approval{}) {
		t.Fatalf("offline runtime approval = %v, %v", a, err)
	}
}

func TestRetainedAndPersistedApprovals(t *testing.T) {
	household := limits("16", "24", "")
	persisted := Approval{limits("16.00", "24.0", ""), rng("18", "23", "0.5")}
	s := fixture(t, "heat")
	s.Retained = Approval{household, rng("17", "21", "1")}
	want := Approval{household, rng("18", "21", "1")}
	got, err := Evaluate(household, persisted, s)
	if err != nil || got != want {
		t.Fatalf("intersection = %+v, %v", got, err)
	}
	s.Current = false
	if got, err := Evaluate(household, persisted, s); err != ErrUnavailable || got != want {
		t.Fatalf("lost restriction on outage: %+v, %v", got, err)
	}
	s.Current = true
	s.Retained = Approval{}
	if afterRestart, err := Evaluate(household, got, s); err != nil || afterRestart != want {
		t.Fatalf("widened after restore: %+v, %v", afterRestart, err)
	}
	for _, bad := range []Approval{
		{household, rng("23", "24", "1")},
		{household, rng("17", "21", "0")},
		{limits("15", "24", ""), rng("17", "21", "1")},
	} {
		s.Retained = bad
		if _, err := Evaluate(household, persisted, s); err == nil {
			t.Errorf("accepted incompatible restriction %+v", bad)
		}
	}
}

func TestIncompatibleStepKeepsBounds(t *testing.T) {
	for _, override := range []string{"", "0.5"} {
		l := limits("16", "24", override)
		last := Approval{l, rng("17", "23", "0.5")}
		want := Approval{l, rng("18", "21", "0.5")}
		heat := fixture(t, "heat")
		narrow := with(heat, "min_temp", "17.8", "max_temp", "21.2", "target_temp_step", "0.3")
		got, err := Evaluate(l, last, narrow)
		if !errors.Is(err, ErrMetadata) || got != want {
			t.Errorf("override %q: retained %+v, error %v", override, got, err)
		}
		if a, err := last.RestrictHardware(narrow); !errors.Is(err, ErrMetadata) || a != want {
			t.Errorf("hardware restriction: %+v, error %v", a, err)
		}
		if restored, err := Evaluate(l, got, heat); err != nil || restored != want {
			t.Errorf("after recovery: %+v, error %v", restored, err)
		}
		if a, err := Evaluate(l, last, with(narrow, "temperature_unit", `"°F"`)); !errors.Is(err, ErrMetadata) || a != last {
			t.Errorf("used conflicting units: %+v, error %v", a, err)
		}
	}
}

func TestRestrictHardware(t *testing.T) {
	prior := Approval{limits("16", "24", ""), rng("17", "23", "0.5")}
	off := with(fixture(t, "off"), "max_temp", "21", "target_temp_step", "1")
	narrow, err := prior.RestrictHardware(off)
	if err != nil || narrow != (Approval{prior.Limits, rng("17", "21", "1")}) {
		t.Fatalf("narrowed approval = %+v, %v", narrow, err)
	}
	if got, err := narrow.RestrictHardware(fixture(t, "heat")); err != nil || got != narrow {
		t.Fatalf("wider metadata changed approval: %+v, %v", got, err)
	}
	stale := off
	stale.Current = false
	for _, tc := range []struct {
		name string
		a    Approval
		s    Snapshot
		want error
	}{
		{"no approval", Approval{}, off, ErrApproval},
		{"invalid approval", Approval{prior.Limits, rng("15", "23", "1")}, off, ErrApproval},
		{"stale", prior, stale, ErrUnavailable},
		{"conflicting unit", prior, with(off, "temperature_unit", `"°F"`), ErrMetadata},
		{"invalid limit", prior, with(off, "max_temp", "null"), ErrMetadata},
		{"disjoint", prior, with(off, "max_temp", "15"), ErrMetadata},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := tc.a.RestrictHardware(tc.s); !errors.Is(err, tc.want) || got != tc.a {
				t.Fatalf("approval = %+v, %v", got, err)
			}
		})
	}
}
