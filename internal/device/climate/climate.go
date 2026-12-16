// Package climate maps a room climate sensor from a current HA snapshot to
// the normalized state that Yandex queries and state callbacks both serve.
// Each property independently takes the first valid source in configured
// order. The package performs no I/O. Source identifiers stay in the local
// Selection and never reach a Measurement.
package climate

import (
	"encoding/json"
	"errors"
	"math/big"
	"regexp"
	"strings"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
)

const (
	floatProperty = "devices.properties.float"
	// maxText bounds the numeric text accepted from HA before exact parsing.
	maxText = 64
	// maxDecimal bounds each published number, like the range numbers in
	// discovery, so responses can be sized in advance.
	maxDecimal = 16
)

// number accepts the JSON number grammar, which also covers the float
// formatting of HA states. The short exponent keeps exact parsing cheap.
// Infinity, NaN, a leading plus, spaces, fractions and other bases never match.
var number = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]{1,3})?$`)

// Reasons a source is rejected. They are local diagnostics only.
var (
	ErrNoSnapshot  = errors.New("no current snapshot")
	ErrNoEntity    = errors.New("entity missing from snapshot")
	ErrUnavailable = errors.New("entity unavailable or unknown")
	ErrNoValue     = errors.New("attribute missing or null")
	ErrNotNumeric  = errors.New("value is not a finite decimal")
	ErrUnit        = errors.New("incompatible unit")
	ErrDeviceClass = errors.New("incompatible device class")
	ErrOutOfRange  = errors.New("value outside the property limits")
	ErrSelector    = errors.New("unsupported selector")
)

// Entity is one HA entity in a snapshot, in the shape of an HA state object.
type Entity struct {
	// State is the entity state exactly as HA reports it.
	State string `json:"state"`
	// Attributes keeps each raw JSON value, so numbers retain their exact decimal text.
	Attributes map[string]json.RawMessage `json:"attributes"`
}

// Snapshot is a current, immutable view of HA from one connection. Mapping
// only reads it and keeps nothing. Pass nil when no current snapshot exists,
// for example after the connection is lost, so earlier data never counts as
// live evidence.
type Snapshot struct {
	// TemperatureUnit is HA's configured temperature unit for this
	// connection. HA reports climate attributes in it.
	TemperatureUnit string
	// Entities maps entity IDs to their state. A removed entity is absent.
	Entities map[string]Entity
}

// Measurement is one published property: the Yandex instance and its
// rounded value as an exact decimal. It carries no source identifiers.
type Measurement struct {
	Property device.Property
	Value    json.Number
}

// MarshalJSON encodes the Yandex float property state that query responses
// and state callbacks share.
func (m Measurement) MarshalJSON() ([]byte, error) {
	type state struct {
		Instance device.Property `json:"instance"`
		Value    json.Number     `json:"value"`
	}
	return json.Marshal(struct {
		Type  string `json:"type"`
		State state  `json:"state"`
	}{floatProperty, state{m.Property, m.Value}})
}

// State is a room sensor's normalized state. It lists only valid properties,
// in publication order, and never invents or reuses a value.
type State struct {
	Measurements []Measurement
}

// Online reports whether any property is valid. An offline sensor answers
// queries with a device error.
func (s State) Online() bool { return len(s.Measurements) > 0 }

// Value returns the published value of a property when it is valid.
func (s State) Value(p device.Property) (json.Number, bool) {
	for _, m := range s.Measurements {
		if m.Property == p {
			return m.Value, true
		}
	}
	return "", false
}

// Source is the local verdict on one configured selector.
type Source struct {
	Selector device.Selector
	// Err is nil for a valid reading, otherwise one of the errors above.
	Err error
}

// Selection records which source answered a property. It stays local, for
// health and logs.
type Selection struct {
	Property device.Property
	// Winner indexes the source that answered, or is -1 when none is valid.
	Winner  int
	Sources []Source
}

// rule is what a property accepts from HA and publishes to Yandex.
type rule struct {
	class  string              // HA sensor device class, checked when supplied
	places int                 // published decimal places
	valid  func(*big.Rat) bool // Yandex limit, checked before and after rounding
}

var (
	hundred = big.NewRat(100, 1)
	rules   = map[device.Property]rule{
		device.Temperature: {"temperature", 1, func(*big.Rat) bool { return true }},
		device.Humidity:    {"humidity", 0, func(x *big.Rat) bool { return x.Sign() >= 0 && x.Cmp(hundred) <= 0 }},
		device.CO2:         {"carbon_dioxide", 0, func(x *big.Rat) bool { return x.Sign() > 0 }},
	}
)

// Map selects, independently for each configured property, the first source
// in configured order that holds a valid reading, so the primary answers
// whenever it is valid. It returns the normalized state and the local
// selection. Map is pure and safe for concurrent use. Devices other than
// room sensors have no readings and map offline.
func Map(d *device.Device, s *Snapshot) (State, []Selection) {
	var state State
	var selection []Selection
	for _, r := range d.Readings() {
		sel := Selection{Property: r.Property, Winner: -1}
		for i, src := range r.Sources {
			v, err := read(r.Property, src, s)
			sel.Sources = append(sel.Sources, Source{src, err})
			if err == nil && sel.Winner < 0 {
				sel.Winner = i
				state.Measurements = append(state.Measurements, Measurement{r.Property, v})
			}
		}
		selection = append(selection, sel)
	}
	return state, selection
}

// read returns the normalized value of one selector or why it is invalid.
// Only a sensor state or the matching measured attribute of a climate entity
// can answer, never a target attribute.
func read(p device.Property, src device.Selector, s *Snapshot) (json.Number, error) {
	r, known := rules[p]
	sensor := known && src.Attribute == "" && strings.HasPrefix(src.Entity, "sensor.")
	climate := known && p != device.CO2 && src.Attribute == "current_"+string(p) && strings.HasPrefix(src.Entity, "climate.")
	if !sensor && !climate {
		return "", ErrSelector
	}
	if s == nil {
		return "", ErrNoSnapshot
	}
	e, ok := s.Entities[src.Entity]
	if !ok {
		return "", ErrNoEntity
	}
	var text string
	var err error
	if sensor {
		text, err = sensorText(p, r, e)
	} else {
		text, err = climateText(p, src.Attribute, e, s.TemperatureUnit)
	}
	if err != nil {
		return "", err
	}
	value, err := normalize(r, text)
	if err != nil {
		return "", err
	}
	if e.State == "unavailable" || e.State == "" {
		return "", ErrUnavailable
	}
	return value, nil
}

// sensorText validates a sensor and returns its state. The unit must match
// exactly and a supplied device class must be the property's own.
func sensorText(p device.Property, r rule, e Entity) (string, error) {
	if raw, ok := attribute(e, "unit_of_measurement"); !ok || !isString(raw, p.Unit().HA) {
		return "", ErrUnit
	}
	if raw, ok := attribute(e, "device_class"); ok && !isString(raw, r.class) {
		return "", ErrDeviceClass
	}
	if e.State == "unavailable" || e.State == "unknown" {
		return "", ErrUnavailable
	}
	return e.State, nil
}

// climateText returns a measured climate attribute. The climate state is its
// HVAC mode, so only unavailability voids the attributes. A declared
// temperature unit must agree with HA's configuration. Humidity is a percentage.
func climateText(p device.Property, name string, e Entity, haUnit string) (string, error) {
	if p == device.Temperature {
		if haUnit != p.Unit().HA {
			return "", ErrUnit
		}
		if unit, present := e.Attributes["temperature_unit"]; present && !isString(unit, haUnit) {
			return "", ErrUnit
		}
	}
	raw, ok := attribute(e, name)
	if !ok {
		// An explicit null during an outage still identifies the attribute.
		// An absent key gives no evidence that the binding is supported.
		if _, present := e.Attributes[name]; present && e.State == "unavailable" {
			return "", ErrUnavailable
		}
		return "", ErrNoValue
	}
	// A JSON string supplies its contents. Any other value supplies its
	// literal text, which only a JSON number turns into a valid decimal.
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, nil
	}
	return string(raw), nil
}

// attribute returns a raw attribute. HA reports an unknown value as null,
// which counts as missing.
func attribute(e Entity, name string) (json.RawMessage, bool) {
	raw := e.Attributes[name]
	if len(raw) == 0 || string(raw) == "null" {
		return nil, false
	}
	return raw, true
}

// isString reports whether raw is the JSON string want.
func isString(raw json.RawMessage, want string) bool {
	var s string
	return json.Unmarshal(raw, &s) == nil && s == want
}

// normalize validates the exact decimal, rounds it to the published
// precision with ties away from zero and validates the result again.
func normalize(r rule, text string) (json.Number, error) {
	if len(text) > maxText || !number.MatchString(text) {
		return "", ErrNotNumeric
	}
	x, ok := new(big.Rat).SetString(text)
	if !ok {
		return "", ErrNotNumeric
	}
	if !r.valid(x) {
		return "", ErrOutOfRange
	}
	// FloatString rounds to nearest with halves away from zero. Parsing its
	// output back gives the exact rounded value and drops a negative zero.
	y, _ := new(big.Rat).SetString(x.FloatString(r.places))
	out := y.FloatString(r.places)
	if !r.valid(y) || len(out) > maxDecimal {
		return "", ErrOutOfRange
	}
	return json.Number(out), nil
}
