package climate

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
)

func describe(c Change) string {
	return strings.TrimSpace(string(c.Status) + " " + show(c.Measurements))
}

func newTracker(t *testing.T, example, id string) *Tracker {
	t.Helper()
	tr, err := NewTracker(lookup(t, example, id))
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

// step is one update: the snapshot edits relative to the base fixture, the
// state queries then serve and the change a callback must carry.
type step struct {
	name   string
	edits  []edit
	state  string
	change string
}

func run(t *testing.T, tr *Tracker, base *Snapshot, steps []step) {
	t.Helper()
	for _, st := range steps {
		s := with(base, st.edits...)
		c := tr.Update(s)
		if got := describe(c); got != st.change {
			t.Errorf("%s: change %q, want %q", st.name, got, st.change)
		}
		if got := show(tr.State().Measurements); got != st.state {
			t.Errorf("%s: state %q, want %q", st.name, got, st.state)
		}
		consistent(t, st.name, tr, s, c)
	}
}

// consistent asserts that queries and callbacks serve one normalized state:
// the tracker agrees with the pure mapper, and each published measurement
// encodes exactly as the query does.
func consistent(t *testing.T, name string, tr *Tracker, s *Snapshot, c Change) {
	t.Helper()
	query := tr.State()
	mapped, _ := Map(tr.device, s)
	if !slices.Equal(mapped.Measurements, query.Measurements) {
		t.Errorf("%s: query %v differs from mapping %v", name, query.Measurements, mapped.Measurements)
	}
	for _, m := range c.Measurements {
		i := slices.IndexFunc(query.Measurements, func(q Measurement) bool { return q.Property == m.Property })
		if i < 0 {
			t.Errorf("%s: callback publishes %s, which queries omit", name, m.Property)
			continue
		}
		callback, _ := json.Marshal(m)
		answer, _ := json.Marshal(query.Measurements[i])
		if !bytes.Equal(callback, answer) {
			t.Errorf("%s: callback %s, query %s", name, callback, answer)
		}
	}
	switch c.Status {
	case Online:
		if !slices.Equal(c.Measurements, query.Measurements) {
			t.Errorf("%s: online without every reading: %v", name, c.Measurements)
		}
	case Offline:
		if query.Online() || c.Measurements != nil {
			t.Errorf("%s: offline with readings %v", name, c.Measurements)
		}
	}
	out, _ := json.Marshal(c.Measurements)
	assertNoLeak(t, out)
}

func winners(tr *Tracker) []int {
	var out []int
	for _, sel := range tr.Selection() {
		out = append(out, sel.Winner)
	}
	return out
}

// TestFallback covers B12. Each primary fails separately, then both together,
// then they recover in reverse order. The target stays 21 throughout.
func TestFallback(t *testing.T) {
	tr := newTracker(t, "household", "living-air")
	base := fixture(t, "household")
	tempFails := delAttr(tempPrimary, "current_temperature")
	humFails := setState(humPrimary, "unavailable")
	for _, tc := range []struct {
		step
		winners []int
	}{
		{step{"initial", nil, healthy, "online " + healthy}, []int{0, 0, 0}},
		{step{"temperature primary fails", []edit{tempFails}, "temperature=19.8 humidity=45 co2_level=735", "temperature=19.8"}, []int{1, 0, 0}},
		{step{"temperature primary recovers", nil, healthy, "temperature=20.4"}, []int{0, 0, 0}},
		{step{"humidity primary fails", []edit{humFails}, "temperature=20.4 humidity=46 co2_level=735", "humidity=46"}, []int{0, 1, 0}},
		{step{"humidity primary recovers", nil, healthy, "humidity=45"}, []int{0, 0, 0}},
		{step{"both primaries fail", []edit{tempFails, humFails}, "temperature=19.8 humidity=46 co2_level=735", "temperature=19.8 humidity=46"}, []int{1, 1, 0}},
		{step{"humidity primary recovers first", []edit{tempFails}, "temperature=19.8 humidity=45 co2_level=735", "humidity=45"}, []int{1, 0, 0}},
		{step{"temperature primary recovers last", nil, healthy, "temperature=20.4"}, []int{0, 0, 0}},
	} {
		run(t, tr, base, []step{tc.step})
		if got := winners(tr); !slices.Equal(got, tc.winners) {
			t.Errorf("%s: winners %v, want %v", tc.name, got, tc.winners)
		}
		s := with(base, tc.edits...)
		if target := string(s.Entities[tempPrimary].Attributes["temperature"]); target != "21" {
			t.Errorf("%s: target %s", tc.name, target)
		}
		if v, _ := tr.State().Value(device.Temperature); v == "21.0" {
			t.Errorf("%s: the target answered the room temperature", tc.name)
		}
	}
}

func TestClimateTemperatureUnitChange(t *testing.T) {
	tr := newTracker(t, "household", "living-air")
	base := fixture(t, "household")
	celsius := setAttr(tempPrimary, "temperature_unit", `"°C"`)
	fahrenheit := []edit{
		setAttr(tempPrimary, "temperature_unit", `"°F"`),
		setAttr(tempPrimary, "current_temperature", "68"),
	}
	run(t, tr, base, []step{
		{"initial", []edit{celsius}, healthy, "online " + healthy},
		{"conflicting unit", fahrenheit, "temperature=19.8 humidity=45 co2_level=735", "temperature=19.8"},
		{"unit restored", []edit{celsius}, healthy, "temperature=20.4"},
	})
}

// TestUnusedSources covers the silent cases of B13: an unchanged primary
// never ages into a failover and an unused fallback never notifies.
func TestUnusedSources(t *testing.T) {
	tr := newTracker(t, "household", "living-air")
	base := fixture(t, "household")
	run(t, tr, base, []step{
		{"initial", nil, healthy, "online " + healthy},
		{"unchanged primary", nil, healthy, ""},
		{"unchanged primary again", nil, healthy, ""},
		{"fallbacks change", []edit{setState(tempFallback, "25.1"), setState(humFallback, "80")}, healthy, ""},
		{"fallbacks fail", []edit{setState(tempFallback, "unavailable"), remove(humFallback)}, healthy, ""},
		{"fallbacks recover", nil, healthy, ""},
	})
	if got := winners(tr); !slices.Equal(got, []int{0, 0, 0}) {
		t.Errorf("winners %v", got)
	}
}

// TestTransitions covers B14: rounding noise, equal-valued source changes,
// partial and total loss, and recovery to the same values.
func TestTransitions(t *testing.T) {
	tr := newTracker(t, "household", "living-air")
	base := fixture(t, "household")
	allFail := []edit{
		setState(tempPrimary, "unavailable"), setState(tempFallback, "unknown"),
		remove(humPrimary), setAttr(humFallback, "unit_of_measurement", `"g/m³"`),
		setState(co2Source, "0"),
	}
	allFailOtherwise := []edit{
		delAttr(tempPrimary, "current_temperature"), setState(tempFallback, "nan"),
		setState(humPrimary, "-1"), setState(humFallback, "101"),
		remove(co2Source),
	}
	run(t, tr, base, []step{
		{"initial", nil, healthy, "online " + healthy},
		{"same rounded value", []edit{setAttr(tempPrimary, "current_temperature", "20.43"), setState(co2Source, "735.4")}, healthy, ""},
		{"rounding tie", []edit{setAttr(tempPrimary, "current_temperature", "20.45")}, "temperature=20.5 humidity=45 co2_level=735", "temperature=20.5"},
		{"equal-valued source change", []edit{delAttr(tempPrimary, "current_temperature"), setState(tempFallback, "20.46")},
			"temperature=20.5 humidity=45 co2_level=735", ""},
		{"below zero", []edit{setAttr(tempPrimary, "current_temperature", "-3.25")}, "temperature=-3.3 humidity=45 co2_level=735", "temperature=-3.3"},
		{"humidity boundaries", []edit{setAttr(tempPrimary, "current_temperature", "-3.25"), setState(humPrimary, "100")},
			"temperature=-3.3 humidity=100 co2_level=735", "humidity=100"},
		{"humidity zero", []edit{setAttr(tempPrimary, "current_temperature", "-3.25"), setState(humPrimary, "0")},
			"temperature=-3.3 humidity=0 co2_level=735", "humidity=0"},
		{"back to base", nil, healthy, "temperature=20.4 humidity=45"},
		{"partial loss", []edit{setState(co2Source, "unknown")}, "temperature=20.4 humidity=45", ""},
		{"partial loss continues", []edit{setState(co2Source, "-735")}, "temperature=20.4 humidity=45", ""},
		{"recovery to the same value", nil, healthy, "co2_level=735"},
		{"total loss", allFail, "", "offline"},
		{"total loss for other reasons", allFailOtherwise, "", ""},
		{"recovery to the same values", nil, healthy, "online " + healthy},
		{"steady", nil, healthy, ""},
		{"total loss again", allFail, "", "offline"},
		{"partial recovery", []edit{setState(tempPrimary, "unavailable"), setState(tempFallback, "unknown"), remove(co2Source)},
			"humidity=45", "online humidity=45"},
		{"full recovery", nil, healthy, "temperature=20.4 co2_level=735"},
	})
}

// TestReconnect drops the HA connection: the sensor goes offline once and a
// new connection's snapshot is the only evidence afterwards.
func TestReconnect(t *testing.T) {
	tr := newTracker(t, "household", "living-air")
	base := fixture(t, "household")
	if c := tr.Update(base); describe(c) != "online "+healthy {
		t.Fatalf("initial %q", describe(c))
	}
	for i, want := range []string{"offline", ""} {
		if c := tr.Update(nil); describe(c) != want {
			t.Errorf("disconnected %d: %q, want %q", i, describe(c), want)
		}
		if tr.State().Online() {
			t.Error("stale state served while disconnected")
		}
		for _, sel := range tr.Selection() {
			for _, src := range sel.Sources {
				if !errors.Is(src.Err, ErrNoSnapshot) {
					t.Errorf("%v: %v", src.Selector, src.Err)
				}
			}
		}
	}
	// CO₂ is missing from the new snapshot: its old value is never reused.
	fresh := with(base, remove(co2Source))
	c := tr.Update(fresh)
	if describe(c) != "online temperature=20.4 humidity=45" {
		t.Errorf("reconnect %q", describe(c))
	}
	consistent(t, "reconnect", tr, fresh, c)
	// Recovered readings are published even at their previous values.
	tr.Update(nil)
	if c := tr.Update(base); describe(c) != "online "+healthy {
		t.Errorf("second reconnect %q", describe(c))
	}
}

func TestFirstUpdate(t *testing.T) {
	tr := newTracker(t, "household", "living-air")
	if tr.State().Online() || tr.Selection() != nil {
		t.Error("online before the first update")
	}
	if c := tr.Update(nil); describe(c) != "offline" {
		t.Errorf("first update without a snapshot %q", describe(c))
	}
	studio := newTracker(t, "studio", "studio-air")
	if c := studio.Update(fixture(t, "studio")); describe(c) != "online temperature=-2.3 humidity=39" {
		t.Errorf("first studio update %q", describe(c))
	}
	if !(Change{}).Empty() || (Change{Status: Offline}).Empty() || (Change{Measurements: []Measurement{{device.CO2, "735"}}}).Empty() {
		t.Error("Empty")
	}
}

func TestNewTrackerRejects(t *testing.T) {
	for _, d := range []*device.Device{nil, lookup(t, "household", "living-heat")} {
		if tr, err := NewTracker(d); !errors.Is(err, ErrNotSensor) || tr != nil {
			t.Errorf("tracker for %v: %v", d, err)
		}
	}
}

// TestIsolation checks that returned values are copies.
func TestIsolation(t *testing.T) {
	tr := newTracker(t, "household", "living-air")
	c := tr.Update(fixture(t, "household"))
	c.Measurements[0].Value = "99.9"
	tr.State().Measurements[1].Value = "99"
	sel := tr.Selection()
	sel[0].Winner = 1
	sel[0].Sources[0].Err = ErrUnit
	if got := show(tr.State().Measurements); got != healthy {
		t.Errorf("state changed to %q", got)
	}
	if got := tr.Selection(); got[0].Winner != 0 || got[0].Sources[0].Err != nil {
		t.Errorf("selection changed to %+v", got[0])
	}
}

// TestConcurrent races the HA stream against queries, health reads and pure
// mapping. Every observed state must be one a snapshot produced.
func TestConcurrent(t *testing.T) {
	air := lookup(t, "household", "living-air")
	tr, _ := NewTracker(air)
	base := fixture(t, "household")
	snapshots := []*Snapshot{
		base,
		with(base, delAttr(tempPrimary, "current_temperature")),
		with(base, setState(humPrimary, "unavailable"), remove(co2Source)),
		nil,
	}
	valid := map[string]bool{"": true}
	for _, s := range snapshots {
		state, _ := Map(air, s)
		valid[show(state.Measurements)] = true
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 400 {
			tr.Update(snapshots[i%len(snapshots)])
		}
	})
	for range 4 {
		wg.Go(func() {
			for range 400 {
				if got := show(tr.State().Measurements); !valid[got] {
					t.Errorf("query observed %q", got)
				}
				_ = tr.Selection()
				if state, _ := Map(air, base); show(state.Measurements) != healthy {
					t.Error("concurrent mapping differs")
				}
			}
		})
	}
	wg.Wait()
}
