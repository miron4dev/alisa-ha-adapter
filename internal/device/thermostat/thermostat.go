// Package thermostat plans writes to a configured thermostat. It computes
// the effective range from the household-approved limits, live HA climate
// metadata and the last persisted approval, and turns one Yandex range
// request into a typed no-op or a single climate.set_temperature call. All
// grid arithmetic uses exact decimals. It performs no I/O: the HA transport
// executes plans and confirms their results.
package thermostat

import (
	"encoding/json"
	"errors"
	"math/big"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
)

// HA climate attributes read by the planner. The temperature attribute is
// the target, never a room reading.
const (
	attrMinTemp  = "min_temp"
	attrMaxTemp  = "max_temp"
	attrStep     = "target_temp_step"
	attrTarget   = "temperature"
	attrLow      = "target_temp_low"
	attrHigh     = "target_temp_high"
	attrFeatures = "supported_features"
	attrModes    = "hvac_modes"
	attrUnit     = "temperature_unit"

	// Home Assistant ClimateEntityFeature.TARGET_TEMPERATURE.
	featureTargetTemperature = 1
)

var (
	// ErrInvalidValue maps to INVALID_VALUE.
	ErrInvalidValue = errors.New("value must be a JSON number and relative a boolean")
	// ErrOff maps to DEVICE_OFF.
	ErrOff = errors.New("thermostat is off")
	// ErrMode maps to INVALID_ACTION. V1 writes only a single target.
	ErrMode = errors.New("dual-target or unsupported operation")
	// ErrUnavailable maps to DEVICE_UNREACHABLE.
	ErrUnavailable = errors.New("thermostat state is unavailable or not current")
	// ErrUnconfirmed maps to DEVICE_UNREACHABLE. Every write needs a
	// numeric target. Relative writes also need it to be confirmed.
	ErrUnconfirmed = errors.New("target unavailable or unconfirmed")
	// ErrMetadata means HA metadata is missing or incompatible. It blocks
	// writes and maps to INTERNAL_ERROR.
	ErrMetadata = errors.New("missing or incompatible thermostat metadata")
	// ErrLimits means the approved limits are missing or invalid, which
	// configuration validation prevents. It maps to INTERNAL_ERROR.
	ErrLimits = errors.New("invalid approved limits")
	// ErrApproval means the persisted approval is unusable. It blocks writes
	// until the operator approves a new range and maps to INTERNAL_ERROR.
	ErrApproval = errors.New("invalid persisted approval")
)

// Code returns the Yandex error code for a lookup or planning error.
// Unrecognized errors are internal faults.
func Code(err error) string {
	switch {
	case errors.Is(err, device.ErrNotFound):
		return "DEVICE_NOT_FOUND"
	case errors.Is(err, device.ErrInvalidAction), errors.Is(err, ErrMode):
		return "INVALID_ACTION"
	case errors.Is(err, ErrInvalidValue):
		return "INVALID_VALUE"
	case errors.Is(err, ErrOff):
		return "DEVICE_OFF"
	case errors.Is(err, ErrUnavailable), errors.Is(err, ErrUnconfirmed):
		return "DEVICE_UNREACHABLE"
	}
	return "INTERNAL_ERROR"
}

// Snapshot is the live view of the configured climate entity.
type Snapshot struct {
	// Current reports that the snapshot comes from the synchronized live HA
	// connection. A previous connection's state is never live evidence.
	Current bool
	// Confirmed reports that no earlier write on this thermostat awaits
	// confirmation, so the temperature attribute is the latest confirmed target.
	Confirmed bool
	// Unit is HA's configured temperature unit, which climate attributes use.
	Unit string
	// State is the entity state: the HVAC mode, unavailable or unknown.
	State string
	// Attributes holds the raw JSON of each attribute. HA omits unsupported ones.
	Attributes map[string]json.RawMessage
}

// present reports whether the attribute exists and is not null.
func (s Snapshot) present(name string) bool {
	raw, ok := s.Attributes[name]
	return ok && string(raw) != "null"
}

// number returns a numeric attribute exactly.
func (s Snapshot) number(name string) (v *big.Rat, ok bool) {
	return parse(s.Attributes[name])
}

func available(state string) bool {
	return state != "" && state != "unavailable" && state != "unknown"
}

func (s Snapshot) dualTarget() bool {
	return s.State == "heat_cool" || s.present(attrLow) || s.present(attrHigh)
}

func singleTargetMode(mode string) bool {
	return mode == "heat" || mode == "cool"
}

// ControlAttribute reports whether planning or the limits layer reads the
// named climate attribute. A change to any other attribute, such as a room
// reading or hvac_action, cannot change a plan.
func ControlAttribute(name string) bool {
	switch name {
	case attrTarget, attrMinTemp, attrMaxTemp, attrStep, attrLow, attrHigh, attrFeatures, attrModes, attrUnit:
		return true
	}
	return false
}

// ValidateRequest checks that the raw JSON value is a finite number and the
// optional relative flag is a boolean.
func ValidateRequest(r Request) error {
	_, _, err := r.parse()
	return err
}

// CanonicalTarget returns the exact canonical decimal representation of
// attributes.temperature when present and finite.
func (s Snapshot) CanonicalTarget() (json.Number, bool) {
	v, ok := s.number(attrTarget)
	if !ok {
		return "", false
	}
	return json.Number(decimal(v)), true
}

// Query returns the live single-target setpoint for Yandex device queries.
// It enforces unit and metadata quarantine checks, reads only
// attributes.temperature, never room measurements, and never reuses stale
// snapshots.
func Query(s Snapshot) (json.Number, error) {
	if !s.Current || !available(s.State) || s.Unit == "" {
		return "", ErrUnavailable
	}
	if err := s.checkUnit(); err != nil {
		return "", err
	}
	if err := s.checkSupport(runtimeRange); err != nil {
		return "", err
	}
	if s.State == "off" {
		return "", ErrOff
	}
	if !singleTargetMode(s.State) {
		return "", ErrMode
	}
	target, ok := s.CanonicalTarget()
	if !ok || len(target) > maxDecimal {
		return "", ErrUnconfirmed
	}
	return target, nil
}

// ReportsTarget checks whether s explicitly reports an active single-target
// setpoint exactly equal to target with no conflicting unit or dual-target
// attributes.
func (s Snapshot) ReportsTarget(target json.Number) bool {
	if !singleTargetMode(s.State) || s.dualTarget() {
		return false
	}
	if raw, present := s.Attributes[attrUnit]; present {
		var unit string
		if json.Unmarshal(raw, &unit) != nil || unit != device.Temperature.Unit().HA {
			return false
		}
	}
	got, ok := s.number(attrTarget)
	want, valid := parse([]byte(target))
	return ok && valid && got.Cmp(want) == 0
}

// Request is one range capability from a Yandex action. Value and Relative
// keep their raw JSON so that wrong types map to INVALID_VALUE.
type Request struct {
	Capability, Instance string
	Value                json.RawMessage
	// Relative is nil when omitted, which requests an absolute target.
	Relative json.RawMessage
}

// parse accepts only a JSON number value and an optional boolean flag.
func (r Request) parse() (value *big.Rat, relative bool, err error) {
	value, ok := parse(r.Value)
	if !ok {
		return nil, false, ErrInvalidValue
	}
	switch string(r.Relative) {
	case "", "false":
		return value, false, nil
	case "true":
		return value, true, nil
	}
	return nil, false, ErrInvalidValue
}

// Plan carries the approval independently of the action outcome.
type Plan struct {
	// Approval is the result of Evaluate for this one snapshot, including on
	// rejected requests. It is not the approval to persist: that one comes
	// from EvaluateLimits across every verified observation.
	Approval Approval
	// Target is the resulting temperature on the grid, or empty on error.
	Target json.Number
	// Write is nil on errors and successful no-ops.
	Write *Write
}

// TargetAllowed reports whether p.Target lies on the approved grid of a.
func (p Plan) TargetAllowed(a Approval) bool {
	if p.Target == "" || a == (Approval{}) {
		return false
	}
	g, ok := parseRange(a.Range)
	if !ok {
		return false
	}
	target, valid := parsePlain(string(p.Target))
	return valid && g.setpoint(target).Cmp(target) == 0
}

// NoOp reports a successful request that needs no HA call.
func (p Plan) NoOp() bool { return p.Target != "" && p.Write == nil }

// Write is one call of the declared operation. Its JSON encoding is the
// complete service data: entity_id and temperature, never hvac_mode, so HA
// keeps the current mode.
type Write struct {
	Operation   device.Operation `json:"-"`
	EntityID    string           `json:"entity_id"`
	Temperature json.Number      `json:"temperature"`
}

// Prepare validates one request against the device, its live snapshot and
// the last approval, and plans the resulting target. d must come from
// Registry.Lookup. Errors arrive in this order: unsupported capability or
// sensor write, invalid value, unavailable state, off, unsupported mode, no
// valid effective range, then a missing or unconfirmed target.
//
// A relative request adds the value to the confirmed target. The result is
// clamped to the effective range, rounded to the nearest step from the
// minimum with ties upward, and clamped again. Only a successful plan can
// contain a write. Plan.Approval reflects this snapshot only; persist the
// approval that EvaluateLimits maintains instead.
func Prepare(d *device.Device, last Approval, s Snapshot, r Request) (Plan, error) {
	_, limits, ok := d.Thermostat()
	if !ok {
		return Plan{}, device.ErrInvalidAction
	}
	g, approval, rangeErr := evaluate(limits, last, s, runtimeRange)
	p := Plan{Approval: approval}
	action, err := d.Resolve(r.Capability, r.Instance)
	if err != nil {
		return p, err
	}
	value, relative, err := r.parse()
	if err != nil {
		return p, err
	}
	if !s.Current || !available(s.State) {
		return p, ErrUnavailable
	}
	if s.State == "off" {
		return p, ErrOff
	}
	if !singleTargetMode(s.State) {
		return p, ErrMode
	}
	if rangeErr != nil {
		return p, rangeErr
	}
	target, ok := s.number(attrTarget)
	if !ok || relative && !s.Confirmed {
		return p, ErrUnconfirmed
	}
	if relative {
		value.Add(value, target)
	}
	t := g.setpoint(value)
	p.Target = json.Number(decimal(t))
	if s.Confirmed && t.Cmp(target) == 0 {
		return p, nil
	}
	p.Write = &Write{action.Operation, action.Entity, p.Target}
	return p, nil
}

// WriteFor returns a copy of the service data only if the plan still matches
// this binding and its target is on the approved grid. The caller remains
// responsible for checking snapshot freshness and dispatch authorization.
func (p Plan) WriteFor(d *device.Device) (Write, bool) {
	entity, limits, ok := d.Thermostat()
	// The target can combine the integer digits of an endpoint and the
	// fractional digits of the step, each bounded separately in discovery.
	if !ok || p.Write == nil || p.Approval.Limits != limits || len(p.Target) > 2*maxDecimal {
		return Write{}, false
	}
	w := *p.Write
	if w.Operation != device.SetTargetTemperature || w.EntityID != entity || w.Temperature != p.Target {
		return Write{}, false
	}
	lo, hi, step, err := parseLimits(limits)
	if err != nil {
		return Write{}, false
	}
	g, err := p.Approval.restore(lo, hi, step)
	target, valid := parsePlain(string(p.Target))
	if err != nil || g.step == nil || !valid || g.setpoint(target).Cmp(target) != 0 {
		return Write{}, false
	}
	return w, true
}
