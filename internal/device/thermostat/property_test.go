package thermostat

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"math/rand"
	"reflect"
	"testing"
	"testing/quick"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
)

// steps are HA target_temp_step values. A configured step is a multiple of
// one of them: whole, double or one and a half, which is incompatible.
var steps = []string{"0.05", "0.1", "0.2", "0.25", "0.5", "1", "2"}

// scenario is one generated thermostat: approved bounds and two successive
// HA metadata snapshots in hundredths of a degree, and one request whose
// value is in thousandths.
type scenario struct {
	AMin, AMax          int32
	Step, Override      uint8
	HMin, HMax          int32
	HStep               uint8
	NoHAStep            bool
	NMin, NMax          int32
	NStep               uint8
	Value, Target       int32
	Relative, Unsettled bool
}

// Generate keeps most scenarios valid so the properties are exercised.
func (scenario) Generate(r *rand.Rand, _ int) reflect.Value {
	sc := scenario{
		AMin: 1000 + r.Int31n(1500), Step: uint8(r.Intn(len(steps))), Override: uint8(r.Intn(4)),
		HMin: r.Int31n(2500), HStep: uint8(r.Intn(len(steps))), NoHAStep: r.Intn(5) == 0,
		NMin: r.Int31n(2500), NStep: uint8(r.Intn(len(steps))),
		Value: r.Int31n(100000) - 50000, Target: 1000 + r.Int31n(2000),
		Relative: r.Intn(2) == 0, Unsettled: r.Intn(5) == 0,
	}
	sc.AMax = sc.AMin + 1 + r.Int31n(1500)
	sc.HMax = sc.HMin + 1 + r.Int31n(3500)
	sc.NMax = sc.NMin + 1 + r.Int31n(3500)
	if r.Intn(3) == 0 {
		sc.Step = sc.HStep // A configured step usually derives from HA's.
	}
	return reflect.ValueOf(sc)
}

func hundredths(n int32) string { return decimal(big.NewRat(int64(n), 100)) }

// onGrid reports whether x is a whole multiple of step, including zero and
// negative multiples.
func onGrid(x, step *big.Rat) bool { return new(big.Rat).Quo(x, step).IsInt() }

func rat(s string) *big.Rat {
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		panic(s)
	}
	return r
}

// snapshot builds a live HA state with the given bounds and step.
func (sc scenario) snapshot(min, max int32, step string, target int32) Snapshot {
	attrs := map[string]json.RawMessage{
		"supported_features": json.RawMessage("1"),
		"hvac_modes":         json.RawMessage(`["heat"]`),
		"min_temp":           json.RawMessage(hundredths(min)),
		"max_temp":           json.RawMessage(hundredths(max)),
		"temperature":        json.RawMessage(hundredths(target)),
	}
	if step != "" {
		attrs["target_temp_step"] = json.RawMessage(step)
	}
	return Snapshot{Current: true, Confirmed: !sc.Unsettled, Unit: "°C", State: "heat", Attributes: attrs}
}

// check asserts the properties of one scenario and returns the first
// violation. planned reports that at least one plan was checked.
func (sc scenario) check() (planned bool, err error) {
	limits := device.Limits{Min: hundredths(sc.AMin), Max: hundredths(sc.AMax)}
	base := steps[int(sc.Step)%len(steps)]
	switch sc.Override % 4 {
	case 1:
		limits.Step = base
	case 2:
		limits.Step = decimal(new(big.Rat).Mul(rat(base), big.NewRat(2, 1)))
	case 3:
		limits.Step = decimal(new(big.Rat).Mul(rat(base), big.NewRat(3, 2)))
	}
	haStep := steps[int(sc.HStep)%len(steps)]
	if sc.NoHAStep {
		haStep = ""
	}
	r, err := device.Compile([]config.Device{{
		ID: "heat", Type: config.Thermostat, Name: "Heat", Room: "Room", Entity: "climate.heat",
		Min: json.Number(limits.Min), Max: json.Number(limits.Max), Step: json.Number(limits.Step),
	}})
	if err != nil {
		return false, err
	}
	heat, _ := r.Lookup("heat")
	first := sc.snapshot(sc.HMin, sc.HMax, haStep, sc.Target)
	a, err := Evaluate(limits, Approval{}, first)
	if err != nil {
		if !errors.Is(err, ErrMetadata) {
			return false, fmt.Errorf("unexpected error %w", err)
		}
		return false, nil
	}
	if err := sc.checkRange(heat, limits, a, first, Approval{}); err != nil {
		return false, fmt.Errorf("first range %v: %w", a.Range, err)
	}
	if err := sc.checkPlan(heat, limits, a, first); err != nil {
		return false, fmt.Errorf("first plan in %v: %w", a.Range, err)
	}

	// A second HA snapshot may narrow or coarsen, but never widen or refine.
	nextStep := steps[int(sc.NStep)%len(steps)]
	if sc.NoHAStep {
		nextStep = ""
	}
	second := sc.snapshot(sc.NMin, sc.NMax, nextStep, sc.Target)
	b, err := Evaluate(limits, a, second)
	if err != nil {
		// Even a rejected update must preserve the intersection on the
		// previous grid whenever at least two setpoints remain.
		want := a
		lo := maxRat(rat(a.Range.Min), big.NewRat(int64(sc.NMin), 100))
		hi := minRat(rat(a.Range.Max), big.NewRat(int64(sc.NMax), 100))
		if g, ok := align(lo, hi, rat(a.Range.Precision)); ok {
			want.Range.Min, want.Range.Max = decimal(g.min), decimal(g.max)
		}
		if !errors.Is(err, ErrMetadata) || b != want {
			return true, fmt.Errorf("failed update retained %v, want %v: %w", b, want, err)
		}
		return true, nil
	}
	if err := sc.checkRange(heat, limits, b, second, a); err != nil {
		return true, fmt.Errorf("second range %v after %v: %w", b.Range, a.Range, err)
	}
	if err := sc.checkPlan(heat, limits, b, second); err != nil {
		return true, fmt.Errorf("second plan in %v: %w", b.Range, err)
	}
	return true, nil
}

// checkRange asserts that the range lies on its grid, within the approved
// and HA limits and the previous approval, and that discovery accepts it.
func (sc scenario) checkRange(d *device.Device, limits device.Limits, a Approval, s Snapshot, prev Approval) error {
	if a.Limits != limits {
		return errors.New("approval lost its limits")
	}
	min, max, step := rat(a.Range.Min), rat(a.Range.Max), rat(a.Range.Precision)
	if !onGrid(min, step) || !onGrid(max, step) || max.Cmp(min) <= 0 {
		return errors.New("endpoints off the grid or fewer than two setpoints")
	}
	for _, bound := range [][2]string{{limits.Min, limits.Max}, {string(s.Attributes["min_temp"]), string(s.Attributes["max_temp"])}} {
		if min.Cmp(rat(bound[0])) < 0 || max.Cmp(rat(bound[1])) > 0 {
			return fmt.Errorf("outside %v", bound)
		}
	}
	if ha, ok := s.Attributes["target_temp_step"]; ok && !multiple(step, rat(string(ha))) {
		return errors.New("step is not a multiple of HA's")
	}
	if limits.Step != "" && !multiple(step, rat(limits.Step)) {
		return errors.New("step is not a multiple of the configured step")
	}
	if prev != (Approval{}) {
		if min.Cmp(rat(prev.Range.Min)) < 0 || max.Cmp(rat(prev.Range.Max)) > 0 || !multiple(step, rat(prev.Range.Precision)) {
			return errors.New("widened or refined the previous approval")
		}
	}
	if _, err := d.Descriptor(func(string) (device.Range, bool) { return a.Range, true }); err != nil {
		return fmt.Errorf("discovery rejects the range: %w", err)
	}
	return nil
}

// checkPlan asserts that the planned target lies on the grid within every
// limit, is the nearest setpoint with ties upward, and is a no-op exactly
// when it equals the confirmed target.
func (sc scenario) checkPlan(d *device.Device, limits device.Limits, a Approval, s Snapshot) error {
	r := Request{Capability: rangeCapability, Instance: "temperature", Value: json.RawMessage(decimal(big.NewRat(int64(sc.Value), 1000)))}
	if sc.Relative {
		r.Relative = json.RawMessage("true")
	}
	p, err := Prepare(d, a, s, r)
	if sc.Relative && sc.Unsettled {
		if !errors.Is(err, ErrUnconfirmed) {
			return fmt.Errorf("stale relative write: %v, %w", p, err)
		}
		return nil
	}
	if err != nil {
		return err
	}
	t, min, max, step := rat(string(p.Target)), rat(a.Range.Min), rat(a.Range.Max), rat(a.Range.Precision)
	if !onGrid(t, step) || t.Cmp(min) < 0 || t.Cmp(max) > 0 {
		return fmt.Errorf("target %s off the grid", p.Target)
	}
	for _, bound := range [][2]string{{limits.Min, limits.Max}, {string(s.Attributes["min_temp"]), string(s.Attributes["max_temp"])}} {
		if t.Cmp(rat(bound[0])) < 0 || t.Cmp(rat(bound[1])) > 0 {
			return fmt.Errorf("target %s outside %v", p.Target, bound)
		}
	}
	want := rat(string(r.Value))
	confirmed := rat(string(s.Attributes["temperature"]))
	if sc.Relative {
		want.Add(want, confirmed)
	}
	want = minRat(maxRat(want, min), max)
	h := new(big.Rat).Quo(step, big.NewRat(2, 1))
	if lo, hi := new(big.Rat).Sub(t, h), new(big.Rat).Add(t, h); want.Cmp(lo) < 0 || want.Cmp(hi) >= 0 {
		return fmt.Errorf("target %s is not the nearest setpoint to %s", p.Target, decimal(want))
	}
	if noop := s.Confirmed && t.Cmp(confirmed) == 0; p.NoOp() != noop {
		return fmt.Errorf("no-op %v, want %v", p.NoOp(), noop)
	}
	if !p.NoOp() && *p.Write != (Write{device.SetTargetTemperature, "climate.heat", p.Target}) {
		return fmt.Errorf("write %+v", *p.Write)
	}
	if w, ok := p.WriteFor(d); ok == p.NoOp() || ok && w != *p.Write {
		return fmt.Errorf("service data disagrees with plan for %s", p.Target)
	}
	return nil
}

// TestProperty checks every generated setpoint against the grid and both
// sets of limits. The source is fixed so failures reproduce.
func TestProperty(t *testing.T) {
	planned := 0
	f := func(sc scenario) bool {
		ok, err := sc.check()
		if err != nil {
			t.Errorf("%+v: %v", sc, err)
			return false
		}
		if ok {
			planned++
		}
		return true
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 3000, Rand: rand.New(rand.NewSource(31))}); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d of 3000 scenarios reached a plan", planned)
	if planned < 1000 {
		t.Errorf("only %d of 3000 scenarios reached a plan", planned)
	}
}

// FuzzPrepare explores arbitrary bounds, steps and requests with the same
// properties. The seeds are the B15 household and studio cases.
func FuzzPrepare(f *testing.F) {
	type seed struct {
		amin, amax, hmin, hmax int32
		step, override, hstep  uint8
		value, target          int32
		relative               bool
	}
	for _, s := range []seed{
		{1600, 2400, 500, 2500, 4, 0, 4, 21000, 1900, false},
		{1600, 2400, 500, 2500, 4, 0, 4, 2000, 2100, true},
		{1600, 2400, 500, 2500, 4, 0, 4, -2000, 2300, true},
		{1600, 2400, 500, 2500, 4, 0, 4, 20250, 2100, false},
		{1600, 2400, 1700, 2300, 4, 0, 4, 30000, 2100, false},
		{1620, 2380, 500, 2500, 3, 2, 1, 20125, 2100, false},
		{1700, 2300, 500, 3000, 4, 1, 4, 21300, 2000, false},
	} {
		f.Add(s.amin, s.amax, s.step, s.override, s.hmin, s.hmax, s.hstep, false, s.hmin, s.hmax, s.hstep, s.value, s.target, s.relative, false)
	}
	f.Fuzz(func(t *testing.T, amin, amax int32, step, override uint8, hmin, hmax int32, hstep uint8, noHAStep bool,
		nmin, nmax int32, nstep uint8, value, target int32, relative, unsettled bool) {
		sc := scenario{amin, amax, step, override, hmin, hmax, hstep, noHAStep, nmin, nmax, nstep, value, target, relative, unsettled}
		if _, err := sc.check(); err != nil && !errors.Is(err, ErrLimits) {
			t.Fatalf("%+v: %v", sc, err)
		}
	})
}
