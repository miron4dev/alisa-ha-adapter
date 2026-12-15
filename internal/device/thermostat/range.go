package thermostat

import (
	"fmt"
	"math/big"
	"regexp"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
)

// maxDecimal is the discovery limit on each range number.
const maxDecimal = 16

var (
	// number is a JSON number. Its exponent may have at most three digits,
	// which keeps exact arithmetic cheap. No binary64 value needs more.
	number = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]{1,3})?$`)
	// plain is a decimal without an exponent, as configuration and discovery use.
	plain = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?$`)
	half  = big.NewRat(1, 2)
	five  = big.NewInt(5)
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
	_, a, err := evaluate(limits, last, s)
	return a, err
}

func evaluate(limits device.Limits, last Approval, s Snapshot) (grid, Approval, error) {
	if last.Limits != limits {
		// The operator deployed revised bounds or step, which approves the new range.
		last = Approval{}
	}
	lo, hi, override, err := parseLimits(limits)
	if err != nil {
		return grid{}, last, err
	}
	var prev grid
	approved := last != (Approval{})
	if approved {
		var ok bool
		if prev, ok = parseRange(last.Range); !ok {
			return grid{}, last, ErrApproval
		}
	}
	if !s.Current || !available(s.State) {
		return grid{}, last, ErrUnavailable
	}
	hlo, hhi, step, err := s.hardware(override)
	if err != nil {
		return grid{}, last, err
	}
	lo, hi = maxRat(lo, hlo), minRat(hi, hhi)
	if approved {
		switch {
		case multiple(prev.step, step):
			step = prev.step
		case !multiple(step, prev.step):
			return grid{}, last, fmt.Errorf("%w: step %s is incompatible with the approved step %s",
				ErrMetadata, decimal(step), last.Range.Precision)
		}
		lo, hi = maxRat(lo, prev.min), minRat(hi, prev.max)
	}
	g, ok := align(lo, hi, step)
	if !ok {
		return grid{}, last, fmt.Errorf("%w: fewer than two setpoints on a %s grid", ErrMetadata, decimal(step))
	}
	r, ok := g.describe()
	if !ok {
		return grid{}, last, fmt.Errorf("%w: range numbers exceed %d characters", ErrMetadata, maxDecimal)
	}
	return g, Approval{limits, r}, nil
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
		a, found := approvals[id]
		return a.Range, ok && found && a.Limits == limits && a.Range != (device.Range{})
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
			return nil, nil, nil, fmt.Errorf("%w: configured step %s does not coarsen %s %s by a whole multiple",
				ErrMetadata, decimal(override), attrStep, decimal(ha))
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

// align rounds lo up and hi down to multiples of step, as HA's frontend
// does. It fails with fewer than two setpoints.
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
		if v[i], ok = parsePlain(s); !ok || len(s) > maxDecimal {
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
func parse(s string) (*big.Rat, bool) {
	if !number.MatchString(s) {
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
	d := new(big.Int).Set(r.Denom())
	twos := d.TrailingZeroBits()
	d.Rsh(d, twos)
	var fives uint
	for q, m := new(big.Int), new(big.Int); ; fives++ {
		if q.QuoRem(d, five, m); m.Sign() != 0 {
			break
		}
		d.Set(q)
	}
	return r.FloatString(int(max(twos, fives)))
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
