package climate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"go.yaml.in/yaml/v3"
)

// Household example entities by role.
const (
	tempPrimary  = "climate.living_room"
	tempFallback = "sensor.switchbot_temperature"
	humPrimary   = "sensor.tado_humidity"
	humFallback  = "sensor.switchbot_humidity"
	co2Source    = "sensor.switchbot_co2"

	healthy = "temperature=20.4 humidity=45 co2_level=735"
)

var (
	tp = device.Selector{Entity: tempPrimary, Attribute: "current_temperature"}
	tf = device.Selector{Entity: tempFallback}
	hp = device.Selector{Entity: humPrimary}
	hf = device.Selector{Entity: humFallback}
	cs = device.Selector{Entity: co2Source}
)

// lookup compiles an example's devices and returns one of them. The config
// package owns strict parsing; these tests only need its output type.
func lookup(t *testing.T, example, id string) *device.Device {
	t.Helper()
	data, err := os.ReadFile("../../../examples/" + example + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Devices []config.Device }
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	r, err := device.Compile(doc.Devices)
	if err != nil {
		t.Fatal(err)
	}
	d, err := r.Lookup(id)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// fixture loads a synthetic snapshot from testdata.
func fixture(t *testing.T, name string) *Snapshot {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		TemperatureUnit string            `json:"temperature_unit"`
		Entities        map[string]Entity `json:"entities"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	return &Snapshot{TemperatureUnit: doc.TemperatureUnit, Entities: doc.Entities}
}

type edit func(*Snapshot)

// with returns an edited copy, leaving base intact as a snapshot must be.
func with(base *Snapshot, edits ...edit) *Snapshot {
	s := &Snapshot{TemperatureUnit: base.TemperatureUnit, Entities: make(map[string]Entity)}
	for id, e := range base.Entities {
		s.Entities[id] = Entity{State: e.State, Attributes: maps.Clone(e.Attributes)}
	}
	for _, f := range edits {
		f(s)
	}
	return s
}

func setState(entity, state string) edit {
	return func(s *Snapshot) {
		e := s.Entities[entity]
		e.State = state
		s.Entities[entity] = e
	}
}

// setAttr sets a raw JSON attribute value.
func setAttr(entity, name, raw string) edit {
	return func(s *Snapshot) { s.Entities[entity].Attributes[name] = json.RawMessage(raw) }
}

func delAttr(entity, name string) edit {
	return func(s *Snapshot) { delete(s.Entities[entity].Attributes, name) }
}

func remove(entity string) edit {
	return func(s *Snapshot) { delete(s.Entities, entity) }
}

func haUnit(unit string) edit {
	return func(s *Snapshot) { s.TemperatureUnit = unit }
}

func show(ms []Measurement) string {
	var out []string
	for _, m := range ms {
		out = append(out, fmt.Sprintf("%s=%s", m.Property, m.Value))
	}
	return strings.Join(out, " ")
}

// checkSelection verifies that the winner is the first valid source and
// that a measurement exists exactly when a source won.
func checkSelection(t *testing.T, state State, selection []Selection) {
	t.Helper()
	for _, sel := range selection {
		winner := -1
		for i, src := range sel.Sources {
			if src.Err == nil {
				winner = i
				break
			}
		}
		_, ok := state.Value(sel.Property)
		if sel.Winner != winner || ok != (winner >= 0) {
			t.Errorf("%s: winner %d, want %d, published %v", sel.Property, sel.Winner, winner, ok)
		}
	}
}

// TestSelection covers B13: only valid sources answer, each property
// independently, and no target or unconfigured reading substitutes.
func TestSelection(t *testing.T) {
	air := lookup(t, "household", "living-air")
	base := fixture(t, "household")
	const (
		tempFallen = "temperature=19.8 humidity=45 co2_level=735"
		humFallen  = "temperature=20.4 humidity=46 co2_level=735"
		noCO2      = "temperature=20.4 humidity=45"
	)
	for _, tc := range []struct {
		name  string
		edits []edit
		want  string
		errs  map[device.Selector]error
	}{
		{"healthy", nil, healthy, nil},

		// Climate temperature attribute.
		{"missing attribute", []edit{delAttr(tempPrimary, "current_temperature")}, tempFallen, map[device.Selector]error{tp: ErrNoValue}},
		{"null attribute", []edit{setAttr(tempPrimary, "current_temperature", "null")}, tempFallen, map[device.Selector]error{tp: ErrNoValue}},
		{"empty raw attribute", []edit{setAttr(tempPrimary, "current_temperature", "")}, tempFallen, map[device.Selector]error{tp: ErrNoValue}},
		{"numeric string attribute", []edit{setAttr(tempPrimary, "current_temperature", `"20.4"`)}, healthy, nil},
		{"exponent attribute", []edit{setAttr(tempPrimary, "current_temperature", "2.04e1")}, healthy, nil},
		{"word attribute", []edit{setAttr(tempPrimary, "current_temperature", `"warm"`)}, tempFallen, map[device.Selector]error{tp: ErrNotNumeric}},
		{"boolean attribute", []edit{setAttr(tempPrimary, "current_temperature", "true")}, tempFallen, map[device.Selector]error{tp: ErrNotNumeric}},
		{"object attribute", []edit{setAttr(tempPrimary, "current_temperature", `{"value":20.4}`)}, tempFallen, map[device.Selector]error{tp: ErrNotNumeric}},
		{"NaN attribute", []edit{setAttr(tempPrimary, "current_temperature", `"NaN"`)}, tempFallen, map[device.Selector]error{tp: ErrNotNumeric}},
		{"infinite attribute", []edit{setAttr(tempPrimary, "current_temperature", `"-Infinity"`)}, tempFallen, map[device.Selector]error{tp: ErrNotNumeric}},
		{"climate unavailable", []edit{setState(tempPrimary, "unavailable")}, tempFallen, map[device.Selector]error{tp: ErrUnavailable}},
		{"unavailable with null reading", []edit{setState(tempPrimary, "unavailable"), setAttr(tempPrimary, "current_temperature", "null")}, tempFallen, map[device.Selector]error{tp: ErrUnavailable}},
		{"unverified attribute", []edit{setState(tempPrimary, "unavailable"), delAttr(tempPrimary, "current_temperature")}, tempFallen, map[device.Selector]error{tp: ErrNoValue}},
		{"unavailable with wrong unit", []edit{setState(tempPrimary, "unavailable"), haUnit("°F")}, tempFallen, map[device.Selector]error{tp: ErrUnit}},
		{"climate without state", []edit{setState(tempPrimary, "")}, tempFallen, map[device.Selector]error{tp: ErrUnavailable}},
		{"climate mode unknown", []edit{setState(tempPrimary, "unknown")}, healthy, nil},
		{"HA in fahrenheit", []edit{haUnit("°F")}, tempFallen, map[device.Selector]error{tp: ErrUnit}},
		{"HA unit unknown", []edit{haUnit("")}, tempFallen, map[device.Selector]error{tp: ErrUnit}},
		{"matching climate unit", []edit{setAttr(tempPrimary, "temperature_unit", `"°C"`)}, healthy, nil},
		{"conflicting climate unit", []edit{setAttr(tempPrimary, "temperature_unit", `"°F"`)}, tempFallen, map[device.Selector]error{tp: ErrUnit}},
		{"null climate unit", []edit{setAttr(tempPrimary, "temperature_unit", "null")}, tempFallen, map[device.Selector]error{tp: ErrUnit}},
		{"numeric climate unit", []edit{setAttr(tempPrimary, "temperature_unit", "1")}, tempFallen, map[device.Selector]error{tp: ErrUnit}},
		{"climate entity removed", []edit{remove(tempPrimary)}, tempFallen, map[device.Selector]error{tp: ErrNoEntity}},

		// Sensor state.
		{"removed entity", []edit{remove(humPrimary)}, humFallen, map[device.Selector]error{hp: ErrNoEntity}},
		{"unknown state", []edit{setState(humPrimary, "unknown")}, humFallen, map[device.Selector]error{hp: ErrUnavailable}},
		{"unavailable state", []edit{setState(humPrimary, "unavailable")}, humFallen, map[device.Selector]error{hp: ErrUnavailable}},
		{"unverified unit", []edit{setState(humPrimary, "unavailable"), delAttr(humPrimary, "unit_of_measurement")}, humFallen, map[device.Selector]error{hp: ErrUnit}},
		{"unknown with wrong class", []edit{setState(humPrimary, "unknown"), setAttr(humPrimary, "device_class", `"moisture"`)}, humFallen, map[device.Selector]error{hp: ErrDeviceClass}},
		{"word state", []edit{setState(humPrimary, "high")}, humFallen, map[device.Selector]error{hp: ErrNotNumeric}},
		{"empty state", []edit{setState(humPrimary, "")}, humFallen, map[device.Selector]error{hp: ErrNotNumeric}},
		{"nan state", []edit{setState(humPrimary, "nan")}, humFallen, map[device.Selector]error{hp: ErrNotNumeric}},
		{"inf state", []edit{setState(humPrimary, "inf")}, humFallen, map[device.Selector]error{hp: ErrNotNumeric}},
		{"unit in state", []edit{setState(humPrimary, "45%")}, humFallen, map[device.Selector]error{hp: ErrNotNumeric}},
		{"wrong unit", []edit{setAttr(humPrimary, "unit_of_measurement", `"g/m³"`)}, humFallen, map[device.Selector]error{hp: ErrUnit}},
		{"missing unit", []edit{delAttr(humPrimary, "unit_of_measurement")}, humFallen, map[device.Selector]error{hp: ErrUnit}},
		{"null unit", []edit{setAttr(humPrimary, "unit_of_measurement", "null")}, humFallen, map[device.Selector]error{hp: ErrUnit}},
		{"numeric unit", []edit{setAttr(humPrimary, "unit_of_measurement", "1")}, humFallen, map[device.Selector]error{hp: ErrUnit}},
		{"soil moisture class", []edit{setAttr(humPrimary, "device_class", `"moisture"`)}, humFallen, map[device.Selector]error{hp: ErrDeviceClass}},
		{"numeric class", []edit{setAttr(humPrimary, "device_class", "7")}, humFallen, map[device.Selector]error{hp: ErrDeviceClass}},
		{"no class", []edit{delAttr(humPrimary, "device_class")}, healthy, nil},
		{"null class", []edit{setAttr(humPrimary, "device_class", "null")}, healthy, nil},
		{"out of range", []edit{setState(humPrimary, "101")}, humFallen, map[device.Selector]error{hp: ErrOutOfRange}},
		{"fallback in fahrenheit", []edit{delAttr(tempPrimary, "current_temperature"), setAttr(tempFallback, "unit_of_measurement", `"°F"`)},
			"humidity=45 co2_level=735", map[device.Selector]error{tp: ErrNoValue, tf: ErrUnit}},

		// CO₂ has a single sensor source.
		{"CO2 in mg/m³", []edit{setAttr(co2Source, "unit_of_measurement", `"mg/m³"`)}, noCO2, map[device.Selector]error{cs: ErrUnit}},
		{"VOC sensor in ppm", []edit{setAttr(co2Source, "device_class", `"volatile_organic_compounds_parts"`)}, noCO2, map[device.Selector]error{cs: ErrDeviceClass}},
		{"CO2 removed", []edit{remove(co2Source)}, noCO2, map[device.Selector]error{cs: ErrNoEntity}},
		{"CO2 zero", []edit{setState(co2Source, "0")}, noCO2, map[device.Selector]error{cs: ErrOutOfRange}},

		// Targets and unconfigured readings never answer a measurement.
		{"target only", []edit{delAttr(tempPrimary, "current_temperature"), remove(tempFallback)},
			"humidity=45 co2_level=735", map[device.Selector]error{tp: ErrNoValue, tf: ErrNoEntity}},
		{"climate humidity unconfigured", []edit{setState(humPrimary, "unavailable"), setState(humFallback, "unavailable")},
			"temperature=20.4 co2_level=735", map[device.Selector]error{hp: ErrUnavailable, hf: ErrUnavailable}},

		// An unused fallback never changes the published value.
		{"unused fallback changes", []edit{setState(tempFallback, "25.1"), setState(humFallback, "80")}, healthy, nil},
		{"unused fallback invalid", []edit{setState(tempFallback, "unavailable"), remove(humFallback)}, healthy,
			map[device.Selector]error{tf: ErrUnavailable, hf: ErrNoEntity}},

		{"everything invalid", []edit{
			setState(tempPrimary, "unavailable"), remove(tempFallback),
			setState(humPrimary, "unknown"), setState(humFallback, "nan"), setState(co2Source, "-1"),
		}, "", map[device.Selector]error{tp: ErrUnavailable, tf: ErrNoEntity, hp: ErrUnavailable, hf: ErrNotNumeric, cs: ErrOutOfRange}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, selection := Map(air, with(base, tc.edits...))
			if got := show(state.Measurements); got != tc.want {
				t.Errorf("state = %q, want %q", got, tc.want)
			}
			if state.Online() != (tc.want != "") {
				t.Errorf("online = %v", state.Online())
			}
			for _, sel := range selection {
				for _, src := range sel.Sources {
					if want := tc.errs[src.Selector]; !errors.Is(src.Err, want) {
						t.Errorf("%s %v: %v, want %v", sel.Property, src.Selector, src.Err, want)
					}
				}
			}
			checkSelection(t, state, selection)
		})
	}
}

// TestNormalize covers the B14 numeric boundaries and rounding. Each raw
// value is validated before rounding and the result again after it.
func TestNormalize(t *testing.T) {
	for _, tc := range []struct {
		p       device.Property
		in, out string
		err     error
	}{
		// Humidity is 0 through 100 inclusive.
		{device.Humidity, "-1", "", ErrOutOfRange},
		{device.Humidity, "-0.4", "", ErrOutOfRange},
		{device.Humidity, "-0", "0", nil},
		{device.Humidity, "0", "0", nil},
		{device.Humidity, "0.4", "0", nil},
		{device.Humidity, "1e-05", "0", nil},
		{device.Humidity, "44.5", "45", nil}, // Half-to-even would give 44.
		{device.Humidity, "45.49", "45", nil},
		{device.Humidity, "45.5", "46", nil},
		{device.Humidity, "99.5", "100", nil},
		{device.Humidity, "100", "100", nil},
		{device.Humidity, "100.0", "100", nil},
		{device.Humidity, "1e2", "100", nil},
		{device.Humidity, "100.4", "", ErrOutOfRange},
		{device.Humidity, "101", "", ErrOutOfRange},

		// CO₂ stays positive after rounding.
		{device.CO2, "-5", "", ErrOutOfRange},
		{device.CO2, "0", "", ErrOutOfRange},
		{device.CO2, "0.0", "", ErrOutOfRange},
		{device.CO2, "0.4", "", ErrOutOfRange},
		{device.CO2, "0.5", "1", nil},
		{device.CO2, "734.5", "735", nil},
		{device.CO2, "735", "735", nil},
		{device.CO2, "735.49", "735", nil},
		{device.CO2, "1E3", "1000", nil},

		// Temperature has no Yandex limit and keeps one decimal place.
		{device.Temperature, "20.4", "20.4", nil},
		{device.Temperature, "20.400000000000002", "20.4", nil},
		{device.Temperature, "20.44", "20.4", nil},
		{device.Temperature, "20.25", "20.3", nil}, // An exact tie that half-to-even rounds down.
		{device.Temperature, "20.35", "20.4", nil},
		{device.Temperature, "20.45", "20.5", nil}, // Just below the tie as a float64.
		{device.Temperature, "21", "21.0", nil},
		{device.Temperature, "0", "0.0", nil},
		{device.Temperature, "0.05", "0.1", nil},
		{device.Temperature, "-0", "0.0", nil},
		{device.Temperature, "-0.04", "0.0", nil}, // No negative zero.
		{device.Temperature, "-0.05", "-0.1", nil},
		{device.Temperature, "-2.25", "-2.3", nil},
		{device.Temperature, "-15.5", "-15.5", nil},
		{device.Temperature, "-1.5e-01", "-0.2", nil},
		{device.Temperature, "1e-999", "0.0", nil},
		{device.Temperature, "99999999999999", "99999999999999.0", nil},
		{device.Temperature, "999999999999999", "", ErrOutOfRange},
		{device.Temperature, "1e999", "", ErrOutOfRange},

		// Malformed and nonfinite text.
		{device.Temperature, "", "", ErrNotNumeric},
		{device.Temperature, " 20.4", "", ErrNotNumeric},
		{device.Temperature, "20.4 ", "", ErrNotNumeric},
		{device.Temperature, "+20.4", "", ErrNotNumeric},
		{device.Temperature, "20.", "", ErrNotNumeric},
		{device.Temperature, ".5", "", ErrNotNumeric},
		{device.Temperature, "020.4", "", ErrNotNumeric},
		{device.Temperature, "20,4", "", ErrNotNumeric},
		{device.Temperature, "0x14", "", ErrNotNumeric},
		{device.Temperature, "1/2", "", ErrNotNumeric},
		{device.Temperature, "1_000", "", ErrNotNumeric},
		{device.Temperature, "1e1000", "", ErrNotNumeric},
		{device.Temperature, "NaN", "", ErrNotNumeric},
		{device.Temperature, "-Inf", "", ErrNotNumeric},
		{device.Temperature, "Infinity", "", ErrNotNumeric},
		{device.Temperature, "1." + strings.Repeat("0", maxText-2), "1.0", nil},
		{device.Temperature, "1." + strings.Repeat("0", maxText-1), "", ErrNotNumeric},
	} {
		got, err := normalize(rules[tc.p], tc.in)
		if string(got) != tc.out || !errors.Is(err, tc.err) {
			t.Errorf("%s %q = %q, %v, want %q, %v", tc.p, tc.in, got, err, tc.out, tc.err)
		}
	}
}

// TestBoundariesThroughSources checks that the same limits apply to sensor
// states, JSON numbers and numeric strings.
func TestBoundariesThroughSources(t *testing.T) {
	air := lookup(t, "household", "living-air")
	base := fixture(t, "household")
	for _, tc := range []struct {
		edits []edit
		want  string
	}{
		{[]edit{setState(humPrimary, "0")}, "temperature=20.4 humidity=0 co2_level=735"},
		{[]edit{setState(humPrimary, "100")}, "temperature=20.4 humidity=100 co2_level=735"},
		{[]edit{setState(humPrimary, "-1")}, "temperature=20.4 humidity=46 co2_level=735"},
		{[]edit{setState(humPrimary, "101"), setState(humFallback, "101")}, "temperature=20.4 co2_level=735"},
		{[]edit{setState(co2Source, "0.5")}, "temperature=20.4 humidity=45 co2_level=1"},
		{[]edit{setState(co2Source, "-735")}, "temperature=20.4 humidity=45"},
		{[]edit{setAttr(tempPrimary, "current_temperature", "-3.25")}, "temperature=-3.3 humidity=45 co2_level=735"},
		{[]edit{setAttr(tempPrimary, "current_temperature", `"-3.25"`)}, "temperature=-3.3 humidity=45 co2_level=735"},
		{[]edit{setAttr(tempPrimary, "current_temperature", "20.35")}, healthy},
	} {
		if got, _ := Map(air, with(base, tc.edits...)); show(got.Measurements) != tc.want {
			t.Errorf("state = %q, want %q", show(got.Measurements), tc.want)
		}
	}
}

// TestStudio uses the independent configuration: a standalone temperature
// sensor without device class and the measured humidity of a climate entity.
func TestStudio(t *testing.T) {
	air := lookup(t, "studio", "studio-air")
	base := fixture(t, "studio")
	humidity := device.Selector{Entity: "climate.zone_7", Attribute: "current_humidity"}
	for _, tc := range []struct {
		name  string
		edits []edit
		want  string
		errs  map[device.Selector]error
	}{
		{"healthy", nil, "temperature=-2.3 humidity=39", nil},
		// Current humidity is a percentage whatever HA's temperature unit is.
		{"HA in fahrenheit", []edit{haUnit("°F")}, "temperature=-2.3 humidity=39", nil},
		{"humidity ignores climate temperature unit", []edit{setAttr("climate.zone_7", "temperature_unit", `"°F"`)}, "temperature=-2.3 humidity=39", nil},
		{"humidity as number", []edit{setAttr("climate.zone_7", "current_humidity", "38.4")}, "temperature=-2.3 humidity=38", nil},
		{"humidity above range", []edit{setAttr("climate.zone_7", "current_humidity", "100.5")}, "temperature=-2.3", map[device.Selector]error{humidity: ErrOutOfRange}},
		{"target humidity only", []edit{delAttr("climate.zone_7", "current_humidity")}, "temperature=-2.3", map[device.Selector]error{humidity: ErrNoValue}},
		{"climate unavailable", []edit{setState("climate.zone_7", "unavailable")}, "temperature=-2.3", map[device.Selector]error{humidity: ErrUnavailable}},
		{"everything invalid", []edit{setState("climate.zone_7", "unavailable"), setState("sensor.wall_probe", "unknown")}, "",
			map[device.Selector]error{humidity: ErrUnavailable, {Entity: "sensor.wall_probe"}: ErrUnavailable}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, selection := Map(air, with(base, tc.edits...))
			if got := show(state.Measurements); got != tc.want {
				t.Errorf("state = %q, want %q", got, tc.want)
			}
			for _, sel := range selection {
				for _, src := range sel.Sources {
					if want := tc.errs[src.Selector]; !errors.Is(src.Err, want) {
						t.Errorf("%s %v: %v, want %v", sel.Property, src.Selector, src.Err, want)
					}
				}
			}
			checkSelection(t, state, selection)
		})
	}
}

func TestNoSnapshot(t *testing.T) {
	air := lookup(t, "household", "living-air")
	state, selection := Map(air, nil)
	if state.Online() || state.Measurements != nil {
		t.Errorf("state without snapshot = %v", state.Measurements)
	}
	if len(selection) != 3 {
		t.Fatalf("selection = %v", selection)
	}
	for _, sel := range selection {
		for _, src := range sel.Sources {
			if !errors.Is(src.Err, ErrNoSnapshot) || sel.Winner != -1 {
				t.Errorf("%s %v: %v", sel.Property, src.Selector, src.Err)
			}
		}
	}
	// An empty snapshot is current but holds nothing.
	if state, _ := Map(air, &Snapshot{TemperatureUnit: "°C"}); state.Online() {
		t.Errorf("empty snapshot = %v", state.Measurements)
	}
	// Devices without readings map offline.
	heat := lookup(t, "household", "living-heat")
	if state, selection := Map(heat, fixture(t, "household")); state.Online() || selection != nil {
		t.Errorf("thermostat mapped to %v %v", state, selection)
	}
}

// TestSelectorGuard repeats the compiled selector rules: a target, a crossed
// attribute or another domain never answers, even if a device carried one.
func TestSelectorGuard(t *testing.T) {
	base := fixture(t, "household")
	for _, tc := range []struct {
		p   device.Property
		src device.Selector
	}{
		{device.Temperature, device.Selector{Entity: tempPrimary, Attribute: "temperature"}},
		{device.Humidity, device.Selector{Entity: tempPrimary, Attribute: "humidity"}},
		{device.Humidity, device.Selector{Entity: tempPrimary, Attribute: "current_temperature"}},
		{device.CO2, device.Selector{Entity: tempPrimary, Attribute: "current_co2_level"}},
		{device.Temperature, device.Selector{Entity: tempPrimary}},
		{device.Temperature, device.Selector{Entity: tempFallback, Attribute: "unit_of_measurement"}},
		{device.Temperature, device.Selector{Entity: "light.lamp"}},
		{"pressure", device.Selector{Entity: tempFallback}},
	} {
		for _, s := range []*Snapshot{base, nil} {
			if v, err := read(tc.p, tc.src, s); !errors.Is(err, ErrSelector) || v != "" {
				t.Errorf("%s %v = %q, %v", tc.p, tc.src, v, err)
			}
		}
	}
}

func TestMapIsPure(t *testing.T) {
	air := lookup(t, "household", "living-air")
	base := fixture(t, "household")
	copied := with(base)
	want, wantSel := Map(air, base)
	for range 3 {
		got, sel := Map(air, base)
		if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(sel, wantSel) {
			t.Fatal("same snapshot mapped differently")
		}
	}
	if !reflect.DeepEqual(base, copied) {
		t.Error("mapping modified the snapshot")
	}
}

// TestEncoding fixes the Yandex property states and checks that no source
// identifier or HA metadata reaches them.
func TestEncoding(t *testing.T) {
	state, _ := Map(lookup(t, "household", "living-air"), fixture(t, "household"))
	got, err := json.Marshal(state.Measurements)
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"type":"devices.properties.float","state":{"instance":"temperature","value":20.4}},` +
		`{"type":"devices.properties.float","state":{"instance":"humidity","value":45}},` +
		`{"type":"devices.properties.float","state":{"instance":"co2_level","value":735}}]`
	if string(got) != want {
		t.Errorf("encoding = %s", got)
	}
	assertNoLeak(t, got)
	neg, _ := json.Marshal(Measurement{device.Temperature, "-0.1"})
	if string(neg) != `{"type":"devices.properties.float","state":{"instance":"temperature","value":-0.1}}` {
		t.Errorf("negative encoding = %s", neg)
	}
}

func assertNoLeak(t *testing.T, out []byte) {
	t.Helper()
	for _, s := range []string{"climate.", "sensor.", "current_", "switchbot", "tado", "unit_of_measurement", "device_class", "°C", "ppm\""} {
		if bytes.Contains(out, []byte(s)) {
			t.Errorf("published state leaks %q: %s", s, out)
		}
	}
}
