package device

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"go.yaml.in/yaml/v3"
)

var update = flag.Bool("update", false, "rewrite golden discovery fixtures")

// load reads only the device list of an example. The config package owns
// strict parsing; these tests exercise compilation of its output type.
func load(t *testing.T, name string) []config.Device {
	t.Helper()
	data, err := os.ReadFile("../../examples/" + name + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Devices []config.Device }
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Devices
}

func mustCompile(t *testing.T, devices []config.Device) *Registry {
	t.Helper()
	r, err := Compile(devices)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// approved uses the household limits as the effective range, as the
// thermostat mapper would when HA metadata is wider.
func approved(r *Registry) Ranges {
	return func(id string) (Range, bool) {
		d, err := r.Lookup(id)
		if err != nil {
			return Range{}, false
		}
		_, l, ok := d.Thermostat()
		if l.Step == "" {
			l.Step = "0.5"
		}
		return Range{l.Min, l.Max, l.Step}, ok
	}
}

func TestGoldenDiscovery(t *testing.T) {
	for _, name := range []string{"household", "studio"} {
		t.Run(name, func(t *testing.T) {
			r := mustCompile(t, load(t, name))
			got, err := r.Discovery("example-42", approved(r))
			if err != nil {
				t.Fatal(err)
			}
			var pretty bytes.Buffer
			if err := json.Indent(&pretty, got, "", "  "); err != nil {
				t.Fatal(err)
			}
			pretty.WriteByte('\n')
			path := filepath.Join("testdata", name+".discovery.json")
			if *update {
				if err := os.WriteFile(path, pretty.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pretty.Bytes(), want) {
				t.Errorf("discovery differs from %s:\n%s", path, pretty.Bytes())
			}
			assertNoLeak(t, got)
		})
	}
}

func assertNoLeak(t *testing.T, out []byte) {
	t.Helper()
	for _, s := range []string{"climate.", "sensor.s", "sensor.t", "sensor.w", "current_", "switchbot", "tado", "zone_7", "manufacturer", "device_info", "custom_data", "min_temp"} {
		if bytes.Contains(out, []byte(s)) {
			t.Errorf("discovery leaks %q: %s", s, out)
		}
	}
}

func TestExamples(t *testing.T) {
	household := mustCompile(t, load(t, "household"))
	studio := mustCompile(t, load(t, "studio"))
	for _, tc := range []struct {
		r            *Registry
		writer       string
		target       string
		limits       Limits
		sensor       string
		readings     []Reading
		subscription []string
	}{
		{
			household, "living-heat", "climate.living_room", Limits{"16", "24", ""}, "living-air",
			[]Reading{
				{Temperature, []Selector{{"climate.living_room", "current_temperature"}, {"sensor.switchbot_temperature", ""}}},
				{Humidity, []Selector{{"sensor.tado_humidity", ""}, {"sensor.switchbot_humidity", ""}}},
				{CO2, []Selector{{"sensor.switchbot_co2", ""}}},
			},
			[]string{"climate.living_room", "sensor.switchbot_co2", "sensor.switchbot_humidity", "sensor.switchbot_temperature", "sensor.tado_humidity"},
		},
		{
			studio, "studio-control", "climate.zone_7", Limits{"17", "23", "0.5"}, "studio-air",
			[]Reading{
				{Temperature, []Selector{{"sensor.wall_probe", ""}}},
				{Humidity, []Selector{{"climate.zone_7", "current_humidity"}}},
			},
			[]string{"climate.zone_7", "sensor.wall_probe"},
		},
	} {
		w, err := tc.r.Lookup(tc.writer)
		if err != nil || w.Type() != Thermostat || w.Name() != "Heating" || w.Room() == "" {
			t.Fatalf("%s: %v %v", tc.writer, w, err)
		}
		if entity, limits, ok := w.Thermostat(); !ok || entity != tc.target || limits != tc.limits || w.Readings() != nil {
			t.Errorf("%s: thermostat %s %v %v", tc.writer, entity, limits, ok)
		}
		s, err := tc.r.Lookup(tc.sensor)
		if err != nil || s.Type() != ClimateSensor {
			t.Fatalf("%s: %v %v", tc.sensor, s, err)
		}
		if entity, _, ok := s.Thermostat(); ok || entity != "" {
			t.Errorf("%s: sensor reports a writable target %q", tc.sensor, entity)
		}
		if got := s.Readings(); fmt.Sprint(got) != fmt.Sprint(tc.readings) {
			t.Errorf("%s readings = %v, want %v", tc.sensor, got, tc.readings)
		}
		if got := tc.r.Subscription(); !slices.Equal(got, tc.subscription) {
			t.Errorf("subscription = %v, want %v", got, tc.subscription)
		}
		var ids []string
		for _, d := range tc.r.Devices() {
			ids = append(ids, d.ID())
		}
		if !slices.Equal(ids, []string{tc.writer, tc.sensor}) {
			t.Errorf("order = %v", ids)
		}
	}
	// The thermostat entity also feeds the room temperature: one subscription
	// entry, both devices remapped on change, one writer.
	if got := household.Dependents("climate.living_room"); !slices.Equal(got, []string{"living-heat", "living-air"}) {
		t.Errorf("dependents = %v", got)
	}
	if got := household.Dependents("sensor.switchbot_co2"); !slices.Equal(got, []string{"living-air"}) {
		t.Errorf("dependents = %v", got)
	}
	if got := household.Dependents("sensor.unconfigured"); got != nil {
		t.Errorf("unconfigured dependents = %v", got)
	}
}

func TestMissingCO2(t *testing.T) {
	r := mustCompile(t, load(t, "studio"))
	out, err := r.Discovery("id", approved(r))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte("co2")) || bytes.Contains(out, []byte("ppm")) {
		t.Errorf("missing CO2 still advertised: %s", out)
	}
	d, _ := r.Lookup("studio-air")
	for _, rd := range d.Readings() {
		if rd.Property == CO2 {
			t.Error("missing CO2 still mapped")
		}
	}
}

func TestEachTypeAlone(t *testing.T) {
	for _, name := range []string{"household", "studio"} {
		for i, want := range []Type{Thermostat, ClimateSensor} {
			devices := load(t, name)[i : i+1]
			r := mustCompile(t, devices)
			out, err := r.Discovery("solo", approved(r))
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Payload struct {
					Devices []Descriptor
				}
			}
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatal(err)
			}
			got := doc.Payload.Devices
			if len(got) != 1 || got[0].Type != want || got[0].ID != devices[0].ID {
				t.Errorf("%s %s alone: %s", name, want, out)
			}
			if want == ClimateSensor && got[0].Capabilities != nil || want == Thermostat && got[0].Properties != nil {
				t.Errorf("%s %s mixes capabilities and properties: %s", name, want, out)
			}
			if len(r.Subscription()) == 0 {
				t.Errorf("%s %s alone has an empty subscription", name, want)
			}
		}
	}
}

func TestDescriptorFlags(t *testing.T) {
	r := mustCompile(t, load(t, "household"))
	for _, d := range r.Devices() {
		desc, err := d.Descriptor(approved(r))
		if err != nil {
			t.Fatal(err)
		}
		if !desc.StatusInfo.Reportable {
			t.Errorf("%s: status_info not reportable", d.ID())
		}
		for _, c := range desc.Capabilities {
			p, ok := c.Parameters.(RangeParameters)
			if !ok || c.Type != "devices.capabilities.range" || !c.Retrievable || !c.Reportable || p.Instance != Temperature ||
				p.Unit != "unit.temperature.celsius" || !p.RandomAccess || p.Range != (RangeValues{"16", "24", "0.5"}) {
				t.Errorf("%s capability %+v", d.ID(), c)
			}
		}
		want := map[Property]string{Temperature: "unit.temperature.celsius", Humidity: "unit.percent", CO2: "unit.ppm"}
		for _, p := range desc.Properties {
			if p.Type != "devices.properties.float" || !p.Retrievable || !p.Reportable || p.Parameters.Unit != want[p.Parameters.Instance] {
				t.Errorf("%s property %+v", d.ID(), p)
			}
		}
	}
	for p, u := range map[Property]string{Temperature: "°C", Humidity: "%", CO2: "ppm"} {
		if p.Unit().HA != u {
			t.Errorf("%s HA unit = %q", p, p.Unit().HA)
		}
	}
}

func TestResolve(t *testing.T) {
	r := mustCompile(t, load(t, "household"))
	heat, _ := r.Lookup("living-heat")
	if a, err := heat.Resolve("devices.capabilities.range", "temperature"); err != nil || a != (Action{SetTargetTemperature, "climate.living_room"}) {
		t.Errorf("thermostat action = %v, %v", a, err)
	}
	air, _ := r.Lookup("living-air")
	for _, tc := range []struct {
		d                    *Device
		capability, instance string
	}{
		{heat, "devices.capabilities.range", "humidity"},
		{heat, "devices.capabilities.on_off", "on"},
		{heat, "devices.capabilities.mode", "thermostat"},
		{heat, "climate.set_hvac_mode", "temperature"},
		{heat, "", ""},
		{air, "devices.capabilities.range", "temperature"},
		{air, "devices.properties.float", "temperature"},
	} {
		if a, err := tc.d.Resolve(tc.capability, tc.instance); !errors.Is(err, ErrInvalidAction) || a != (Action{}) {
			t.Errorf("%s %s/%s = %v, %v", tc.d.ID(), tc.capability, tc.instance, a, err)
		}
	}
	for _, id := range []string{"", "unknown", "climate.living_room", "LIVING-HEAT", "living-heat "} {
		if d, err := r.Lookup(id); !errors.Is(err, ErrNotFound) || d != nil {
			t.Errorf("Lookup(%q) = %v, %v", id, d, err)
		}
	}
}

func thermostat(id, entity, min, max string) config.Device {
	return config.Device{ID: id, Type: config.Thermostat, Name: "Heat " + id, Room: "Room", Entity: entity, Min: json.Number(min), Max: json.Number(max)}
}

func sensor(id string, props map[string]config.Reading) config.Device {
	return config.Device{ID: id, Type: config.ClimateSensor, Name: "Air " + id, Room: "Room", Properties: props}
}

func sel(entity, attribute string) config.Selector {
	return config.Selector{Entity: entity, Attribute: attribute}
}

func TestSharedSelectors(t *testing.T) {
	for _, bounds := range [][2]string{{"16", "24"}, {"17", "22"}} {
		_, err := Compile([]config.Device{thermostat("a", "climate.hall", "16", "24"), thermostat("b", "climate.hall", bounds[0], bounds[1])})
		if err == nil || !strings.Contains(err.Error(), "a and b") || !strings.Contains(err.Error(), "climate.hall") {
			t.Errorf("second writer with bounds %v: %v", bounds, err)
		}
	}
	probe := sel("sensor.probe", "")
	r := mustCompile(t, []config.Device{
		thermostat("w", "climate.hall", "16", "24"),
		sensor("r1", map[string]config.Reading{"temperature": {Primary: sel("climate.hall", "current_temperature"), Fallback: &probe}}),
		sensor("r2", map[string]config.Reading{
			"temperature": {Primary: probe},
			"humidity":    {Primary: sel("climate.hall", "current_humidity")},
		}),
	})
	if got := r.Subscription(); !slices.Equal(got, []string{"climate.hall", "sensor.probe"}) {
		t.Errorf("subscription = %v", got)
	}
	if got := r.Dependents("climate.hall"); !slices.Equal(got, []string{"w", "r1", "r2"}) {
		t.Errorf("dependents = %v", got)
	}
	writers := 0
	for _, d := range r.Devices() {
		if _, _, ok := d.Thermostat(); ok {
			writers++
		}
	}
	if writers != 1 {
		t.Errorf("writers = %d", writers)
	}
}

func TestChangedBindings(t *testing.T) {
	base := load(t, "household")
	r := mustCompile(t, base)
	before, _ := r.Discovery("id", approved(r))
	fingerprints := func(r *Registry) []string {
		var out []string
		for _, d := range r.Devices() {
			out = append(out, d.Fingerprint())
		}
		return out
	}
	old := fingerprints(r)

	// Replacing the entities behind both IDs keeps discovery identical but
	// changes the binding, so pending work for the old binding can be dropped.
	replaced := load(t, "household")
	replaced[0].Entity = "climate.replacement"
	replaced[1].Properties["co2_level"] = config.Reading{Primary: sel("sensor.replacement_co2", "")}
	r2 := mustCompile(t, replaced)
	after, _ := r2.Discovery("id", approved(r2))
	if !bytes.Equal(before, after) {
		t.Errorf("replacement changed discovery:\n%s\n%s", before, after)
	}
	if got := fingerprints(r2); got[0] == old[0] || got[1] == old[1] {
		t.Errorf("replacement kept fingerprints %v", got)
	}
	if r2.Dependents("climate.living_room") == nil || r2.Dependents("sensor.switchbot_co2") != nil {
		t.Errorf("stale subscription: %v", r2.Subscription())
	}
	if a, _ := mustLookup(t, r2, "living-heat").Resolve("devices.capabilities.range", "temperature"); a.Entity != "climate.replacement" {
		t.Errorf("action targets %q", a.Entity)
	}

	// Name and room change discovery, not the binding.
	renamed := load(t, "household")
	renamed[0].Name, renamed[1].Room = "Radiator", "Lounge"
	r3 := mustCompile(t, renamed)
	if got := fingerprints(r3); !slices.Equal(got, old) {
		t.Errorf("rename changed fingerprints")
	}
	if out, _ := r3.Discovery("id", approved(r3)); bytes.Equal(out, before) {
		t.Error("rename kept discovery")
	}

	// Limits, source order and removed fallbacks change the binding.
	for name, edit := range map[string]func([]config.Device){
		"limits": func(d []config.Device) { d[0].Max = "23" },
		"step":   func(d []config.Device) { d[0].Step = "0.5" },
		"swapped": func(d []config.Device) {
			h := d[1].Properties["humidity"]
			p := h.Primary
			h.Primary, h.Fallback = *h.Fallback, &p
			d[1].Properties["humidity"] = h
		},
		"removed": func(d []config.Device) {
			h := d[1].Properties["humidity"]
			h.Fallback = nil
			d[1].Properties["humidity"] = h
		},
	} {
		devices := load(t, "household")
		edit(devices)
		if got := fingerprints(mustCompile(t, devices)); slices.Equal(got, old) {
			t.Errorf("%s kept fingerprints", name)
		}
	}
	if !slices.Equal(fingerprints(mustCompile(t, load(t, "household"))), old) {
		t.Error("fingerprints are not deterministic")
	}
}

func mustLookup(t *testing.T, r *Registry, id string) *Device {
	t.Helper()
	d, err := r.Lookup(id)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestCompileRejects(t *testing.T) {
	probe := sel("sensor.probe", "")
	tooMany := make([]config.Device, MaxDevices+1)
	for i := range tooMany {
		tooMany[i] = sensor(fmt.Sprint("s", i), map[string]config.Reading{"temperature": {Primary: probe}})
	}
	for name, devices := range map[string][]config.Device{
		"empty":            nil,
		"too many":         tooMany,
		"unknown type":     {{ID: "x", Type: "switch", Name: "X", Room: "R", Entity: "climate.x"}},
		"brand type":       {{ID: "x", Type: "tado", Name: "X", Room: "R", Entity: "climate.x"}},
		"missing name":     {{ID: "x", Type: config.Thermostat, Room: "R", Entity: "climate.x", Min: "16", Max: "24"}},
		"missing id":       {{Type: config.Thermostat, Name: "X", Room: "R", Entity: "climate.x", Min: "16", Max: "24"}},
		"duplicate id":     {thermostat("x", "climate.a", "16", "24"), sensor("x", map[string]config.Reading{"temperature": {Primary: probe}})},
		"sensor writer":    {thermostat("x", "sensor.a", "16", "24")},
		"missing limits":   {thermostat("x", "climate.a", "", "24")},
		"thermostat props": {{ID: "x", Type: config.Thermostat, Name: "X", Room: "R", Entity: "climate.a", Min: "16", Max: "24", Properties: map[string]config.Reading{"temperature": {Primary: probe}}}},
		"sensor entity":    {{ID: "x", Type: config.ClimateSensor, Name: "X", Room: "R", Entity: "climate.a", Properties: map[string]config.Reading{"temperature": {Primary: probe}}}},
		"sensor limits":    {{ID: "x", Type: config.ClimateSensor, Name: "X", Room: "R", Max: "24", Properties: map[string]config.Reading{"temperature": {Primary: probe}}}},
		"no properties":    {sensor("x", map[string]config.Reading{})},
		"unknown property": {sensor("x", map[string]config.Reading{"pressure": {Primary: probe}})},
		"target attribute": {sensor("x", map[string]config.Reading{"temperature": {Primary: sel("climate.a", "temperature")}})},
		"target humidity":  {sensor("x", map[string]config.Reading{"humidity": {Primary: sel("climate.a", "humidity")}})},
		"crossed attr":     {sensor("x", map[string]config.Reading{"humidity": {Primary: sel("climate.a", "current_temperature")}})},
		"climate co2":      {sensor("x", map[string]config.Reading{"co2_level": {Primary: sel("climate.a", "current_co2_level")}})},
		"sensor attribute": {sensor("x", map[string]config.Reading{"temperature": {Primary: sel("sensor.a", "raw")}})},
		"climate state":    {sensor("x", map[string]config.Reading{"temperature": {Primary: sel("climate.a", "")}})},
		"other domain":     {sensor("x", map[string]config.Reading{"temperature": {Primary: sel("light.a", "")}})},
		"bare domain":      {sensor("x", map[string]config.Reading{"temperature": {Primary: sel("sensor.", "")}})},
		"same fallback":    {sensor("x", map[string]config.Reading{"temperature": {Primary: probe, Fallback: &probe}})},
		"bad fallback":     {sensor("x", map[string]config.Reading{"temperature": {Primary: probe, Fallback: &config.Selector{Entity: "switch.a"}}})},
	} {
		if r, err := Compile(devices); err == nil || r != nil {
			t.Errorf("%s: compiled", name)
		}
	}
}

func TestDiscoverySizeBoundary(t *testing.T) {
	devices := func(pad int) []config.Device {
		d := load(t, "household")
		d[1].Name += strings.Repeat("я", pad/2) + strings.Repeat("a", pad%2)
		return d
	}
	r := mustCompile(t, devices(0))
	worst, err := r.Discovery(widestRequestID, func(string) (Range, bool) { return widestRange, true })
	if err != nil {
		t.Fatal(err)
	}
	pad := MaxResponse - len(worst)
	r, err = Compile(devices(pad))
	if err != nil {
		t.Fatalf("exactly %d bytes in the worst case: %v", MaxResponse, err)
	}
	if out, err := r.Discovery(widestRequestID, func(string) (Range, bool) { return widestRange, true }); err != nil || len(out) != MaxResponse {
		t.Fatalf("worst case = %d bytes, %v", len(out), err)
	}
	// A real request ID at the length limit still fits and is echoed intact.
	id := strings.Repeat("\"", MaxRequestID)
	out, err := r.Discovery(id, approved(r))
	if err != nil || len(out) > MaxResponse || !json.Valid(out) {
		t.Fatalf("real response = %d bytes, %v", len(out), err)
	}
	var doc struct {
		RequestID string `json:"request_id"`
	}
	if json.Unmarshal(out, &doc) != nil || doc.RequestID != id {
		t.Errorf("request ID not echoed: %s", out)
	}
	if _, err := Compile(devices(pad + 1)); err == nil || !strings.Contains(err.Error(), "5000") {
		t.Errorf("one byte over: %v", err)
	}
	// Discovery never truncates when given inputs outside the preflight bounds.
	if out, err := r.Discovery(strings.Repeat("x", MaxResponse), approved(r)); !errors.Is(err, ErrTooLarge) || out != nil {
		t.Errorf("oversized runtime response = %d bytes, %v", len(out), err)
	}
}

func TestDiscoveryRanges(t *testing.T) {
	r := mustCompile(t, load(t, "household"))
	if out, err := r.Discovery("id", func(string) (Range, bool) { return Range{}, false }); !errors.Is(err, ErrNoDescriptor) || out != nil {
		t.Errorf("missing range = %s, %v", out, err)
	}
	for _, rg := range []Range{
		{"24", "16", "0.5"},
		{"16", "16", "0.5"},
		{"16", "24", "0"},
		{"16", "24", "-0.5"},
		{"16", "24", "8.5"},
		{"16", "24", "1e-1"},
		{"NaN", "24", "0.5"},
		{"16", "Inf", "0.5"},
		{"016", "24", "0.5"},
		{"16.", "24", "0.5"},
		{"", "24", "0.5"},
		{"16", "24", "0." + strings.Repeat("1", maxDecimal-1)},
	} {
		if out, err := r.Discovery("id", func(string) (Range, bool) { return rg, true }); err == nil || out != nil {
			t.Errorf("range %v accepted: %s", rg, out)
		}
	}
	for _, rg := range []Range{{"16", "24", "8"}, {"-5.5", "35", "0.1"}, widestRange} {
		if _, err := r.Discovery("id", func(string) (Range, bool) { return rg, true }); err != nil {
			t.Errorf("range %v rejected: %v", rg, err)
		}
	}
	// Sensors never need a range.
	sensors := mustCompile(t, load(t, "studio")[1:])
	if _, err := sensors.Discovery("id", func(string) (Range, bool) { return Range{}, false }); err != nil {
		t.Error(err)
	}
	// Nil Ranges callback must return ErrNoDescriptor rather than panicking.
	if _, err := r.Discovery("id", nil); !errors.Is(err, ErrNoDescriptor) {
		t.Errorf("nil ranges: got %v, want ErrNoDescriptor", err)
	}
}

func TestImmutable(t *testing.T) {
	devices := load(t, "household")
	r := mustCompile(t, devices)
	want, _ := r.Discovery("id", approved(r))
	wantSub := r.Subscription()

	// Mutating the source configuration or any returned value changes nothing.
	devices[0].Entity = "climate.other"
	devices[1].Properties["humidity"] = config.Reading{Primary: sel("sensor.other", "")}
	r.Subscription()[0] = "sensor.other"
	r.Dependents("climate.living_room")[0] = "other"
	r.Devices()[0] = nil
	air := mustLookup(t, r, "living-air")
	air.Readings()[0].Sources[0] = Selector{"sensor.other", ""}
	air.Entities()[0] = "sensor.other"

	if got, _ := r.Discovery("id", approved(r)); !bytes.Equal(got, want) {
		t.Error("discovery changed")
	}
	if !slices.Equal(r.Subscription(), wantSub) || r.Dependents("climate.living_room")[0] != "living-heat" || r.Devices()[0] == nil {
		t.Error("registry changed")
	}
	if air.Readings()[0].Sources[0].Entity != "climate.living_room" || air.Entities()[0] != "climate.living_room" {
		t.Error("device changed")
	}
}

func TestConcurrentReads(t *testing.T) {
	r := mustCompile(t, load(t, "household"))
	want, _ := r.Discovery("id", approved(r))
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				if got, err := r.Discovery("id", approved(r)); err != nil || !bytes.Equal(got, want) {
					t.Error("concurrent discovery differs")
				}
				for _, d := range r.Devices() {
					_ = d.Readings()
					_, _ = d.Resolve("devices.capabilities.range", "temperature")
				}
				_ = r.Dependents("climate.living_room")
			}
		})
	}
	wg.Wait()
}

func TestNeedsTemperatureUnit(t *testing.T) {
	cases := []struct {
		name    string
		devices []config.Device
		want    bool
	}{
		{
			name:    "thermostat only",
			devices: []config.Device{thermostat("heat", "climate.living", "16", "24")},
			want:    true,
		},
		{
			name: "sensor with climate current_temperature",
			devices: []config.Device{{
				ID: "air", Type: config.ClimateSensor, Name: "Air", Room: "Room",
				Properties: map[string]config.Reading{
					"temperature": {Primary: sel("climate.living", "current_temperature")},
				},
			}},
			want: true,
		},
		{
			name: "sensor with sensor temp and climate current_humidity",
			devices: []config.Device{{
				ID: "air", Type: config.ClimateSensor, Name: "Air", Room: "Room",
				Properties: map[string]config.Reading{
					"temperature": {Primary: sel("sensor.temp", "")},
					"humidity":    {Primary: sel("climate.living", "current_humidity")},
				},
			}},
			want: false,
		},
		{
			name: "sensor with co2 only",
			devices: []config.Device{{
				ID: "air", Type: config.ClimateSensor, Name: "Air", Room: "Room",
				Properties: map[string]config.Reading{
					"co2_level": {Primary: sel("sensor.co2", "")},
				},
			}},
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := mustCompile(t, tc.devices)
			if got := r.NeedsTemperatureUnit(); got != tc.want {
				t.Errorf("NeedsTemperatureUnit() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDiscoveryFingerprint(t *testing.T) {
	base := load(t, "household")
	r1 := mustCompile(t, base)
	body1, fp1, err := r1.DiscoveryWithFingerprint("req-1", approved(r1))
	if err != nil {
		t.Fatal(err)
	}
	body2, fp2, err := r1.DiscoveryWithFingerprint("req-2-different", approved(r1))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(body1, body2) {
		t.Fatal("different request IDs produced identical discovery body")
	}
	if fp1 != fp2 {
		t.Fatal("request ID changed discovery fingerprint")
	}
	fpOnly, err := r1.DiscoveryFingerprint(approved(r1))
	if err != nil || fpOnly != fp1 {
		t.Fatalf("DiscoveryFingerprint = %x (%v), want %x", fpOnly, err, fp1)
	}

	// Internal HA binding replacement keeps visible discovery fingerprint unchanged.
	replaced := load(t, "household")
	replaced[0].Entity = "climate.replacement"
	replaced[1].Properties["co2_level"] = config.Reading{Primary: sel("sensor.replacement_co2", "")}
	rReplaced := mustCompile(t, replaced)
	fpReplaced, err := rReplaced.DiscoveryFingerprint(approved(rReplaced))
	if err != nil || fpReplaced != fp1 {
		t.Fatalf("entity replacement changed discovery fingerprint: %v", err)
	}

	// Visible changes (name, room, range, removed property/device, order) change the fingerprint.
	narrowed := func(id string) (Range, bool) {
		if id == "living-heat" {
			return Range{"17", "23", "0.5"}, true
		}
		return Range{}, false
	}
	if fpNarrow, err := r1.DiscoveryFingerprint(narrowed); err != nil || fpNarrow == fp1 {
		t.Fatalf("narrowed range kept fingerprint: %v", err)
	}
	renamed := load(t, "household")
	renamed[0].Name = "Radiator"
	rRenamed := mustCompile(t, renamed)
	if fpRenamed, err := rRenamed.DiscoveryFingerprint(approved(rRenamed)); err != nil || fpRenamed == fp1 {
		t.Fatalf("rename kept fingerprint: %v", err)
	}
	reordered := []config.Device{base[1], base[0]}
	rReordered := mustCompile(t, reordered)
	if fpReordered, err := rReordered.DiscoveryFingerprint(approved(rReordered)); err != nil || fpReordered == fp1 {
		t.Fatalf("reordering devices kept fingerprint: %v", err)
	}

	// Unvalidated thermostat range fails with ErrNoDescriptor.
	if _, err := r1.DiscoveryFingerprint(nil); !errors.Is(err, ErrNoDescriptor) {
		t.Fatalf("nil ranges: got %v, want ErrNoDescriptor", err)
	}
	if _, _, err := r1.DiscoveryWithFingerprint("id", nil); !errors.Is(err, ErrNoDescriptor) {
		t.Fatalf("DiscoveryWithFingerprint nil ranges: got %v, want ErrNoDescriptor", err)
	}
	if _, _, err := r1.DiscoveryWithFingerprint(strings.Repeat("x", MaxResponse), approved(r1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized DiscoveryWithFingerprint: got %v, want ErrTooLarge", err)
	}
}
