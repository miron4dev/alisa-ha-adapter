package thermostat

import (
	"encoding/json"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strconv"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
)

const (
	// Match the climate mapper's input bound before parsing exact numbers.
	maxText = 64
	// maxDecimal is the discovery limit on each range number.
	maxDecimal = 16
)

var (
	// number is a JSON number. Its exponent may have at most three digits,
	// which keeps exact arithmetic cheap. No binary64 value needs more.
	number = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]{1,3})?$`)
	// plain is a decimal without an exponent, as configuration and discovery use.
	plain = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?$`)
	half  = big.NewRat(1, 2)
)

// Approval is the last approved effective range of one logical thermostat.
// Persist it by device ID and pass it back after a restart.
type Approval struct {
	// Limits are the configured limits the range was approved under. A
	// deployed change to min, max or step is the operator's explicit
	// approval of a new range.
	Limits device.Limits `json:"limits"`
	// Range is the effective range. Its precision is the grid step.
	Range device.Range `json:"range"`
}

// Evaluate computes the effective range from the approved limits, the last
// approval and live HA metadata. It returns the approval to persist, whose
// range is the one discovery advertises and writes use.
//
// The range is the intersection of the approved limits with HA's min_temp
// and max_temp, with both endpoints rounded inward to multiples of the step.
// The step is HA's target_temp_step. A configured step replaces a missing HA
// step or coarsens HA's step by a whole multiple. Under unchanged limits the
// range also stays within the last approval: narrower HA limits and a coarser
// HA step apply at once, but an HA update, replacement or restart never
// widens the range or refines the step.
//
// On error, writes are blocked and the returned approval is the one that
// still applies: last when it was approved under the same limits, otherwise
// the zero Approval, which has no descriptor.
func Evaluate(limits device.Limits, last Approval, s Snapshot) (Approval, error) {
	_, a, err := evaluate(limits, last, s, runtimeRange)
	return a, err
}

// Validate checks a persisted approval against the configured limits.
// It returns the zero Approval for a first deployment or a numeric change
// to configured limits, a canonical Approval under the configured spelling
// when valid, or ErrApproval when corrupt.
func (a Approval) Validate(limits device.Limits) (Approval, error) {
	lo, hi, override, err := parseLimits(limits)
	if err != nil {
		return Approval{}, err
	}
	g, err := a.restore(lo, hi, override)
	if err != nil {
		return Approval{}, err
	}
	return canonical(limits, g), nil
}

// EvaluateLimits applies one verified-Celsius observation to the limits layer.
//
// It returns:
//   - next: the valid approval to retain for discovery and persistence (never
//     widened, never corrupted by malformed input, preserved on <2 points)
//   - gridBlocked: true when the observation has invalid bounds, an
//     incompatible step, or <2 setpoints in the intersection
//   - supportErr: nil when capabilities and mode metadata are compatible
func EvaluateLimits(limits device.Limits, last Approval, s Snapshot) (next Approval, gridBlocked bool, supportErr error) {
	lo, hi, override, err := parseLimits(limits)
	if err != nil {
		return last, true, err
	}
	prev, err := last.restore(lo, hi, override)
	if err != nil {
		return last, true, err
	}
	last = canonical(limits, prev)

	supportErr = s.checkSupport(runtimeRange)

	// Unit check applies before any bound narrowing.
	if s.Unit != device.Temperature.Unit().HA {
		return last, true, fmt.Errorf("%w: HA temperature unit is not %s", ErrMetadata, device.Temperature.Unit().HA)
	}
	if raw, present := s.Attributes["temperature_unit"]; present {
		var unit string
		if json.Unmarshal(raw, &unit) != nil || unit != s.Unit {
			return last, true, fmt.Errorf("%w: temperature_unit conflicts with HA", ErrMetadata)
		}
	}

	// First range requires full valid support (off is allowed, unavailable is not).
	if prev.step == nil {
		if supportErr != nil {
			return Approval{}, true, supportErr
		}
		hlo, hhi, step, err := s.hardware(override)
		if err != nil || hlo.Cmp(hhi) > 0 {
			if err == nil {
				err = fmt.Errorf("%w: min_temp exceeds max_temp", ErrMetadata)
			}
			return Approval{}, true, err
		}
		g, ok := align(maxRat(lo, hlo), minRat(hi, hhi), step)
		if !ok {
			return Approval{}, true, fmt.Errorf("%w: fewer than two setpoints on the effective grid", ErrMetadata)
		}
		r, ok := g.describe()
		if !ok {
			return Approval{}, true, fmt.Errorf("%w: range numbers exceed %d characters", ErrMetadata, maxDecimal)
		}
		return Approval{limits, r}, false, nil
	}

	// Existing approval: valid Celsius bounds narrow even when off, unsupported,
	// dual-target, or missing target.
	hlo, okLo := s.number(attrMinTemp)
	hhi, okHi := s.number(attrMaxTemp)
	if !okLo || !okHi || hlo.Cmp(hhi) > 0 {
		return last, true, supportErr
	}
	narrowLo := maxRat(maxRat(lo, hlo), prev.min)
	narrowHi := minRat(minRat(hi, hhi), prev.max)

	step, stepErr := s.hardwareStep(override)
	if stepErr == nil {
		var effStep *big.Rat
		switch {
		case multiple(prev.step, step):
			effStep = prev.step
		case multiple(step, prev.step):
			effStep = step
		default:
			stepErr = fmt.Errorf("%w: HA step is incompatible with the approved step", ErrMetadata)
		}
		if stepErr == nil {
			g, ok := align(narrowLo, narrowHi, effStep)
			if !ok {
				// Preserve last valid descriptor, block writes until >=2 points return.
				return last, true, supportErr
			}
			r, ok := g.describe()
			if !ok {
				return last, true, supportErr
			}
			return Approval{limits, r}, false, supportErr
		}
	}

	// Incompatible or missing step blocks writes, while valid Celsius
	// bounds still narrow onto the last allowed grid if >=2 points remain.
	if g, ok := align(narrowLo, narrowHi, prev.step); ok {
		if r, ok := g.describe(); ok {
			return Approval{limits, r}, true, supportErr
		}
	}
	return last, true, supportErr
}

// CheckSupport validates single-target capability and hvac_modes compatibility.
func CheckSupport(s Snapshot) error {
	return s.checkSupport(runtimeRange)
}

func canonical(limits device.Limits, g grid) Approval {
	if g.step == nil {
		return Approval{}
	}
	r, _ := g.describe()
	return Approval{limits, r}
}

func (s Snapshot) checkSupport(purpose rangePurpose) error {
	if purpose == runtimeRange && (!s.Current || !available(s.State)) {
		return ErrUnavailable
	}
	if s.dualTarget() {
		return ErrMode
	}
	var features uint64
	if !s.present(attrFeatures) || json.Unmarshal(s.Attributes[attrFeatures], &features) != nil {
		return fmt.Errorf("%w: %s must be an unsigned integer", ErrMetadata, attrFeatures)
	}
	if features&featureTargetTemperature == 0 {
		return ErrMode
	}
	var modes []string
	if !s.present(attrModes) || json.Unmarshal(s.Attributes[attrModes], &modes) != nil || slices.Contains(modes, "") {
		return fmt.Errorf("%w: %s must be a list of nonempty strings", ErrMetadata, attrModes)
	}
	if !slices.ContainsFunc(modes, singleTargetMode) {
		return fmt.Errorf("%w: %s must include heat or cool", ErrMode, attrModes)
	}
	if singleTargetMode(s.State) && !slices.Contains(modes, s.State) {
		return fmt.Errorf("%w: %s does not include active mode %s", ErrMetadata, attrModes, s.State)
	}
	return nil
}

func (s Snapshot) hardwareStep(override *big.Rat) (*big.Rat, error) {
	step := override
	if s.present(attrStep) {
		ha, ok := s.number(attrStep)
		switch {
		case !ok || ha.Sign() <= 0:
			return nil, fmt.Errorf("%w: %s must be a positive number", ErrMetadata, attrStep)
		case override == nil:
			step = ha
		case !multiple(override, ha):
			return nil, fmt.Errorf("%w: configured step must be a whole multiple of %s", ErrMetadata, attrStep)
		}
	}
	if step == nil {
		return nil, fmt.Errorf("%w: %s is missing and no device-verified step is configured", ErrMetadata, attrStep)
	}
	return step, nil
}

// Preview checks a fresh REST observation against the proposed configuration.
// It returns no approval or write. ErrUnavailable with a range means that
// the hardware metadata could be verified despite a temporary outage.
func Preview(limits device.Limits, s Snapshot) (device.Range, error) {
	_, a, err := evaluate(limits, Approval{}, s, previewRange)
	if err != nil {
		return device.Range{}, err
	}
	switch {
	case s.State == "":
		return device.Range{}, fmt.Errorf("%w: missing HVAC state", ErrMetadata)
	case !available(s.State):
		return a.Range, ErrUnavailable
	case s.State == "off":
		return a.Range, nil
	case !singleTargetMode(s.State):
		return device.Range{}, ErrMode
	}
	if _, ok := s.number(attrTarget); !ok {
		return device.Range{}, ErrUnconfirmed
	}
	return a.Range, nil
}

type rangePurpose int

const (
	runtimeRange rangePurpose = iota
	previewRange
)

func evaluate(limits device.Limits, last Approval, s Snapshot, purpose rangePurpose) (grid, Approval, error) {
	lo, hi, override, err := parseLimits(limits)
	if err != nil {
		return grid{}, last, err
	}
	prev, err := last.restore(lo, hi, override)
	if err != nil {
		return grid{}, last, err
	}
	if prev.step == nil {
		last = Approval{}
	}
	if purpose == runtimeRange && (!s.Current || !available(s.State)) {
		return grid{}, last, ErrUnavailable
	}
	if s.dualTarget() {
		return grid{}, last, ErrMode
	}
	// A range-only device can report null low and high targets while off.
	// Require explicit single-target support before approving its descriptor.
	var features uint64
	if !s.present(attrFeatures) || json.Unmarshal(s.Attributes[attrFeatures], &features) != nil {
		return grid{}, last, fmt.Errorf("%w: %s must be an unsigned integer", ErrMetadata, attrFeatures)
	}
	if features&featureTargetTemperature == 0 {
		return grid{}, last, ErrMode
	}
	// The feature bit alone does not guarantee a mode the planner can use.
	// Check the advertised modes even while off or previewing an outage.
	var modes []string
	if !s.present(attrModes) || json.Unmarshal(s.Attributes[attrModes], &modes) != nil || slices.Contains(modes, "") {
		return grid{}, last, fmt.Errorf("%w: %s must be a list of nonempty strings", ErrMetadata, attrModes)
	}
	if !slices.ContainsFunc(modes, singleTargetMode) {
		return grid{}, last, fmt.Errorf("%w: %s must include heat or cool", ErrMode, attrModes)
	}
	if singleTargetMode(s.State) && !slices.Contains(modes, s.State) {
		return grid{}, last, fmt.Errorf("%w: %s does not include active mode %s", ErrMetadata, attrModes, s.State)
	}
	hlo, hhi, step, err := s.hardware(override)
	if err != nil {
		return grid{}, last, err
	}
	lo, hi = maxRat(lo, hlo), minRat(hi, hhi)
	if prev.step != nil {
		switch {
		case multiple(prev.step, step):
			step = prev.step
		case !multiple(step, prev.step):
			return grid{}, last, fmt.Errorf("%w: HA step is incompatible with the approved step", ErrMetadata)
		}
		lo, hi = maxRat(lo, prev.min), minRat(hi, prev.max)
	}
	g, ok := align(lo, hi, step)
	if !ok {
		return grid{}, last, fmt.Errorf("%w: fewer than two setpoints on the effective grid", ErrMetadata)
	}
	r, ok := g.describe()
	if !ok {
		return grid{}, last, fmt.Errorf("%w: range numbers exceed %d characters", ErrMetadata, maxDecimal)
	}
	return g, Approval{limits, r}, nil
}

// restore returns an empty grid for a first deployment or a change to the
// numeric limits. Reformatting a decimal must never approve a wider range.
func (a Approval) restore(lo, hi, override *big.Rat) (grid, error) {
	if a == (Approval{}) {
		return grid{}, nil
	}
	oldLo, oldHi, oldStep, err := parseLimits(a.Limits)
	if err != nil {
		return grid{}, ErrApproval
	}
	if lo.Cmp(oldLo) != 0 || hi.Cmp(oldHi) != 0 ||
		(override == nil) != (oldStep == nil) || override != nil && override.Cmp(oldStep) != 0 {
		return grid{}, nil
	}
	g, ok := parseRange(a.Range)
	if !ok || g.min.Cmp(lo) < 0 || g.max.Cmp(hi) > 0 || override != nil && g.step.Cmp(override) != 0 {
		return grid{}, ErrApproval
	}
	return g, nil
}

// Ranges serves discovery from the persisted approvals by device ID. Only an
// approval under the thermostat's current limits has a descriptor, so after
// a revised configuration discovery fails with device.ErrNoDescriptor until
// live metadata validates the new range.
func Ranges(r *device.Registry, approvals map[string]Approval) device.Ranges {
	return func(id string) (device.Range, bool) {
		d, err := r.Lookup(id)
		if err != nil {
			return device.Range{}, false
		}
		_, limits, ok := d.Thermostat()
		if !ok {
			return device.Range{}, false
		}
		lo, hi, step, err := parseLimits(limits)
		if err != nil {
			return device.Range{}, false
		}
		a := approvals[id]
		g, err := a.restore(lo, hi, step)
		return a.Range, err == nil && g.step != nil
	}
}

// parseLimits reads the approved bounds and the optional device-verified step.
func parseLimits(l device.Limits) (lo, hi, step *big.Rat, err error) {
	lo, okLo := parsePlain(l.Min)
	hi, okHi := parsePlain(l.Max)
	if !okLo || !okHi || hi.Cmp(lo) <= 0 {
		return nil, nil, nil, fmt.Errorf("%w: min and max are required and max must exceed min", ErrLimits)
	}
	if l.Step != "" {
		var ok bool
		if step, ok = parsePlain(l.Step); !ok || step.Sign() <= 0 {
			return nil, nil, nil, fmt.Errorf("%w: step must be positive", ErrLimits)
		}
	}
	return lo, hi, step, nil
}

// hardware returns HA's limits and the grid step.
func (s Snapshot) hardware(override *big.Rat) (lo, hi, step *big.Rat, err error) {
	if s.Unit != device.Temperature.Unit().HA {
		return nil, nil, nil, fmt.Errorf("%w: HA temperature unit is not %s", ErrMetadata, device.Temperature.Unit().HA)
	}
	if raw, present := s.Attributes["temperature_unit"]; present {
		var unit string
		if json.Unmarshal(raw, &unit) != nil || unit != s.Unit {
			return nil, nil, nil, fmt.Errorf("%w: temperature_unit conflicts with HA", ErrMetadata)
		}
	}
	lo, okLo := s.number(attrMinTemp)
	hi, okHi := s.number(attrMaxTemp)
	if !okLo || !okHi {
		return nil, nil, nil, fmt.Errorf("%w: %s and %s must be numbers", ErrMetadata, attrMinTemp, attrMaxTemp)
	}
	step = override
	if s.present(attrStep) {
		ha, ok := s.number(attrStep)
		switch {
		case !ok || ha.Sign() <= 0:
			return nil, nil, nil, fmt.Errorf("%w: %s must be a positive number", ErrMetadata, attrStep)
		case override == nil:
			step = ha
		case !multiple(override, ha):
			return nil, nil, nil, fmt.Errorf("%w: configured step must be a whole multiple of %s", ErrMetadata, attrStep)
		}
	}
	if step == nil {
		return nil, nil, nil, fmt.Errorf("%w: %s is missing and no device-verified step is configured", ErrMetadata, attrStep)
	}
	return lo, hi, step, nil
}

// grid is a validated effective range: every multiple of step from min to
// max inclusive, with at least two setpoints. Its values are never mutated.
type grid struct{ min, max, step *big.Rat }

// align rounds lo up and hi down to multiples of step.
// It fails with fewer than two setpoints.
func align(lo, hi, step *big.Rat) (grid, bool) {
	up := floor(new(big.Rat).Quo(new(big.Rat).Neg(lo), step))
	g := grid{times(up.Neg(up), step), times(floor(new(big.Rat).Quo(hi, step)), step), step}
	return g, g.max.Cmp(g.min) > 0
}

// setpoint clamps v to the range, rounds it to the nearest step from the
// minimum with ties upward, and clamps again.
func (g grid) setpoint(v *big.Rat) *big.Rat {
	k := new(big.Rat).Sub(g.clamp(v), g.min)
	k.Quo(k, g.step).Add(k, half)
	r := times(floor(k), g.step)
	return g.clamp(r.Add(r, g.min))
}

func (g grid) clamp(v *big.Rat) *big.Rat {
	return minRat(maxRat(v, g.min), g.max)
}

// describe formats the grid for discovery and persistence. It fails when a
// number exceeds the discovery limit.
func (g grid) describe() (device.Range, bool) {
	r := device.Range{Min: decimal(g.min), Max: decimal(g.max), Precision: decimal(g.step)}
	return r, len(r.Min) <= maxDecimal && len(r.Max) <= maxDecimal && len(r.Precision) <= maxDecimal
}

// parseRange restores a persisted range, accepting only what describe produces.
func parseRange(r device.Range) (grid, bool) {
	var v [3]*big.Rat
	for i, s := range []string{r.Min, r.Max, r.Precision} {
		var ok bool
		if len(s) > maxDecimal {
			return grid{}, false
		}
		if v[i], ok = parsePlain(s); !ok {
			return grid{}, false
		}
	}
	if v[2].Sign() <= 0 {
		return grid{}, false
	}
	g, ok := align(v[0], v[1], v[2])
	return g, ok && g.min.Cmp(v[0]) == 0 && g.max.Cmp(v[1]) == 0
}

// parse reads a JSON number exactly.
func parse(raw []byte) (*big.Rat, bool) {
	if len(raw) > maxText || !number.Match(raw) {
		return nil, false
	}
	s := string(raw)
	// Reject overflow for JSON peers using binary64. Discard the rounded
	// result and use the original decimal for all comparisons and arithmetic.
	if _, err := strconv.ParseFloat(s, 64); err != nil {
		return nil, false
	}
	return new(big.Rat).SetString(s)
}

// parsePlain reads a decimal without an exponent exactly.
func parsePlain(s string) (*big.Rat, bool) {
	if !plain.MatchString(s) {
		return nil, false
	}
	return new(big.Rat).SetString(s)
}

// decimal formats r as an exact plain decimal. Every value here derives
// from decimal inputs, so its denominator has no prime factors but 2 and 5.
func decimal(r *big.Rat) string {
	places, _ := r.FloatPrec()
	return r.FloatString(places)
}

// floor returns the greatest integer not above x. Div rounds toward negative
// infinity for a positive divisor, and Rat denominators are always positive.
func floor(x *big.Rat) *big.Int {
	return new(big.Int).Div(x.Num(), x.Denom())
}

// times returns k·step.
func times(k *big.Int, step *big.Rat) *big.Rat {
	r := new(big.Rat).SetInt(k)
	return r.Mul(r, step)
}

// multiple reports whether a is a whole positive multiple of b.
func multiple(a, b *big.Rat) bool {
	q := new(big.Rat).Quo(a, b)
	return q.IsInt() && q.Sign() > 0
}

func maxRat(a, b *big.Rat) *big.Rat {
	if a.Cmp(b) >= 0 {
		return a
	}
	return b
}

func minRat(a, b *big.Rat) *big.Rat {
	if a.Cmp(b) <= 0 {
		return a
	}
	return b
}
