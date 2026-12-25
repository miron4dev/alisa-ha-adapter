// Package device compiles validated configuration into the single closed
// mapping used by discovery, state, actions and callbacks. It performs no I/O.
// Everything outside this package addresses devices only through it, so
// unconfigured entities, attributes and HA operations stay unreachable.
package device

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
)

// MaxDevices is the Yandex discovery limit.
const MaxDevices = 301

// Type is the Yandex device type of a compiled mapping.
type Type string

const (
	// Thermostat is the Yandex device type for a writable thermostat.
	Thermostat Type = "devices.types.thermostat"
	// ClimateSensor is the Yandex device type for a read-only room sensor.
	ClimateSensor Type = "devices.types.sensor.climate"
)

// Property is a Yandex float property instance published by a room sensor.
type Property string

const (
	// Temperature is the Yandex room temperature float property.
	Temperature Property = "temperature"
	// Humidity is the Yandex room humidity float property.
	Humidity Property = "humidity"
	// CO2 is the Yandex room CO2 float property.
	CO2 Property = "co2_level"
)

// Unit pairs the advertised Yandex unit with the only HA unit accepted
// for the reading. V1 performs no unit conversion.
type Unit struct {
	Yandex, HA string
}

// properties lists every room sensor property in publication order.
var properties = []Property{Temperature, Humidity, CO2}

var units = map[Property]Unit{
	Temperature: {"unit.temperature.celsius", "°C"},
	Humidity:    {"unit.percent", "%"},
	CO2:         {"unit.ppm", "ppm"},
}

// Unit returns the units for a known property.
func (p Property) Unit() Unit { return units[p] }

// Selector names one HA value. An empty Attribute selects the entity state.
type Selector struct {
	Entity, Attribute string
}

// Reading is one room sensor property with its sources in priority order.
type Reading struct {
	Property Property
	Sources  []Selector
}

// Operation is an explicitly declared HA write. Only the HA transport turns
// it into a request, so neither callers nor configuration can name a service.
type Operation string

// SetTargetTemperature calls climate.set_temperature with only entity_id and temperature.
const SetTargetTemperature Operation = "climate.set_temperature"

const (
	rangeCapability = "devices.capabilities.range"
	floatProperty   = "devices.properties.float"
)

// Action is a resolved, permitted write against the device's configured entity.
type Action struct {
	Operation Operation
	Entity    string
}

// Limits are the household-approved thermostat bounds as exact decimals.
// An empty Step means use HA's target_temp_step.
type Limits struct {
	Min, Max, Step string
}

var (
	// ErrNotFound maps to DEVICE_NOT_FOUND.
	ErrNotFound = errors.New("unknown device")
	// ErrInvalidAction maps to INVALID_ACTION.
	ErrInvalidAction = errors.New("unsupported capability or instance")
)

// Device is an immutable compiled device. Accessors return copies.
type Device struct {
	id, name, room string
	typ            Type
	target         string // Thermostat only: the single writable climate entity.
	limits         Limits
	readings       []Reading
	fingerprint    string
}

// ID returns the configured logical Yandex device identifier.
func (d *Device) ID() string { return d.id }

// Name returns the configured Yandex display name.
func (d *Device) Name() string { return d.name }

// Room returns the configured Yandex room name.
func (d *Device) Room() string { return d.room }

// Type returns the compiled Yandex device type.
func (d *Device) Type() Type { return d.typ }

// Fingerprint identifies the device's binding: type, selectors, units,
// operations and approved limits. Name and room are excluded because they
// do not affect whether pending work may still be delivered.
func (d *Device) Fingerprint() string { return d.fingerprint }

// Thermostat returns the writable entity and approved limits.
func (d *Device) Thermostat() (entity string, limits Limits, ok bool) {
	return d.target, d.limits, d.typ == Thermostat
}

// Readings returns the room sensor's configured properties in publication order.
func (d *Device) Readings() []Reading {
	var out []Reading
	for _, r := range d.readings {
		out = append(out, Reading{r.Property, slices.Clone(r.Sources)})
	}
	return out
}

// Entities returns the HA entities this device depends on, sorted and unique.
func (d *Device) Entities() []string {
	var out []string
	if d.target != "" {
		out = append(out, d.target)
	}
	for _, r := range d.readings {
		for _, s := range r.Sources {
			out = append(out, s.Entity)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Resolve checks a requested capability before any HA call. Read-only
// devices never produce an action.
func (d *Device) Resolve(capability, instance string) (Action, error) {
	if d.typ != Thermostat || capability != rangeCapability || instance != string(Temperature) {
		return Action{}, ErrInvalidAction
	}
	return Action{SetTargetTemperature, d.target}, nil
}

// Registry is the compiled, immutable configuration revision.
type Registry struct {
	devices    []*Device
	byID       map[string]*Device
	dependents map[string][]string
	entities   []string
}

// NeedsTemperatureUnit reports whether any selector or target uses HA climate temperatures.
func (r *Registry) NeedsTemperatureUnit() bool {
	for _, d := range r.devices {
		if d.Type() == Thermostat {
			return true
		}
		for _, reading := range d.readings {
			for _, src := range reading.Sources {
				if reading.Property == Temperature && src.Attribute != "" {
					return true
				}
			}
		}
	}
	return false
}

// Compile builds the registry and rejects anything that cannot be exposed,
// including a discovery response that could exceed the size limit.
func Compile(devices []config.Device) (*Registry, error) {
	if len(devices) < 1 || len(devices) > MaxDevices {
		return nil, fmt.Errorf("devices: expected 1 to %d devices", MaxDevices)
	}
	r := &Registry{byID: make(map[string]*Device), dependents: make(map[string][]string)}
	writers := make(map[string]string)
	for _, c := range devices {
		if c.ID == "" || c.Name == "" || c.Room == "" {
			return nil, errors.New("devices: id, name and room are required")
		}
		if r.byID[c.ID] != nil {
			return nil, fmt.Errorf("duplicate device id %s", c.ID)
		}
		d, err := compile(c)
		if err != nil {
			return nil, fmt.Errorf("device %s: %w", c.ID, err)
		}
		if d.target != "" {
			if first, ok := writers[d.target]; ok {
				return nil, fmt.Errorf("devices %s and %s both write to %s", first, d.id, d.target)
			}
			writers[d.target] = d.id
		}
		r.devices = append(r.devices, d)
		r.byID[d.id] = d
		for _, e := range d.Entities() {
			r.dependents[e] = append(r.dependents[e], d.id)
		}
	}
	for e := range r.dependents {
		r.entities = append(r.entities, e)
	}
	slices.Sort(r.entities)
	if len(r.entities) == 0 {
		// HA treats an empty subscribe_entities filter as all entities.
		return nil, errors.New("devices: no HA entities to subscribe to")
	}
	if err := r.preflight(); err != nil {
		return nil, err
	}
	return r, nil
}

// CompileLogical builds a logical-only Registry for DMZ Broker mode with zero
// Home Assistant entities, selectors, or thermostat limits, while still running
// the worst-case 5,000-byte discovery preflight (ADR-0007 §1).
func CompileLogical(devices []config.Device) (*Registry, error) {
	if len(devices) < 1 || len(devices) > MaxDevices {
		return nil, fmt.Errorf("devices: expected 1 to %d devices", MaxDevices)
	}
	r := &Registry{byID: make(map[string]*Device), dependents: make(map[string][]string)}
	for _, c := range devices {
		if c.ID == "" || c.Name == "" || c.Room == "" {
			return nil, errors.New("devices: id, name and room are required")
		}
		if r.byID[c.ID] != nil {
			return nil, fmt.Errorf("duplicate device id %s", c.ID)
		}
		if c.Entity != "" || c.Min != "" || c.Max != "" || c.Step != "" || c.Properties != nil {
			return nil, fmt.Errorf("device %s: broker mode forbids HA entity, limits, and selector mappings", c.ID)
		}
		d := &Device{id: c.ID, name: c.Name, room: c.Room}
		switch c.Type {
		case config.Thermostat:
			if len(c.LogicalProperties) != 0 {
				return nil, fmt.Errorf("device %s: thermostat cannot have properties", c.ID)
			}
			d.typ = Thermostat
		case config.ClimateSensor:
			if len(c.LogicalProperties) == 0 {
				return nil, fmt.Errorf("device %s: sensor.climate requires properties", c.ID)
			}
			want := make(map[string]bool, len(c.LogicalProperties))
			for _, p := range c.LogicalProperties {
				if want[p] {
					return nil, fmt.Errorf("device %s: duplicate property %s", c.ID, p)
				}
				want[p] = true
			}
			d.typ = ClimateSensor
			for _, p := range properties {
				if want[string(p)] {
					d.readings = append(d.readings, Reading{Property: p})
				}
			}
			if len(d.readings) != len(want) {
				return nil, fmt.Errorf("device %s: properties allow only temperature, humidity and co2_level", c.ID)
			}
		default:
			return nil, fmt.Errorf("device %s: type must be thermostat or sensor.climate", c.ID)
		}
		d.fingerprint = d.binding()
		r.devices = append(r.devices, d)
		r.byID[d.id] = d
	}
	if err := r.preflight(); err != nil {
		return nil, err
	}
	return r, nil
}

func compile(c config.Device) (*Device, error) {
	d := &Device{id: c.ID, name: c.Name, room: c.Room}
	switch c.Type {
	case config.Thermostat:
		if !config.ValidEntityID(c.Entity) || !strings.HasPrefix(c.Entity, "climate.") || c.Properties != nil {
			return nil, errors.New("thermostat requires one climate entity and no properties")
		}
		if c.Min == "" || c.Max == "" {
			return nil, errors.New("thermostat requires approved min and max")
		}
		d.typ, d.target = Thermostat, c.Entity
		d.limits = Limits{string(c.Min), string(c.Max), string(c.Step)}
	case config.ClimateSensor:
		if c.Entity != "" || c.Min != "" || c.Max != "" || c.Step != "" || len(c.Properties) == 0 {
			return nil, errors.New("sensor.climate requires properties only")
		}
		d.typ = ClimateSensor
		for _, p := range properties {
			if cr, ok := c.Properties[string(p)]; ok {
				r, err := reading(p, cr)
				if err != nil {
					return nil, err
				}
				d.readings = append(d.readings, r)
			}
		}
		if len(d.readings) != len(c.Properties) {
			return nil, errors.New("properties allow only temperature, humidity and co2_level")
		}
	default:
		return nil, errors.New("type must be thermostat or sensor.climate")
	}
	d.fingerprint = d.binding()
	return d, nil
}

func reading(p Property, c config.Reading) (Reading, error) {
	r := Reading{Property: p}
	for _, s := range []*config.Selector{&c.Primary, c.Fallback} {
		if s == nil {
			continue
		}
		sel := Selector{s.Entity, s.Attribute}
		if !permitted(p, sel) || slices.Contains(r.Sources, sel) {
			return Reading{}, fmt.Errorf("%s: invalid or repeated selector", p)
		}
		r.Sources = append(r.Sources, sel)
	}
	return r, nil
}

// permitted closes the selector space: sensor states, or the matching
// measured attribute of a climate entity. Never a target attribute.
func permitted(p Property, s Selector) bool {
	if !config.ValidEntityID(s.Entity) {
		return false
	}
	switch {
	case strings.HasPrefix(s.Entity, "sensor."):
		return s.Attribute == ""
	case strings.HasPrefix(s.Entity, "climate."):
		return p != CO2 && s.Attribute == "current_"+string(p)
	}
	return false
}

func (d *Device) binding() string {
	type unitReading struct {
		Property Property
		Unit     Unit
		Sources  []Selector
	}
	var b struct {
		Type       Type
		Operations []Action      `json:",omitempty"`
		Limits     *Limits       `json:",omitempty"`
		Readings   []unitReading `json:",omitempty"`
	}
	b.Type = d.typ
	if d.typ == Thermostat {
		b.Operations = []Action{{SetTargetTemperature, d.target}}
		b.Limits = &d.limits
	}
	for _, r := range d.readings {
		b.Readings = append(b.Readings, unitReading{r.Property, r.Property.Unit(), r.Sources})
	}
	data, err := json.Marshal(b)
	if err != nil {
		panic(err) // Plain strings always encode.
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Devices returns the devices in configuration order.
func (r *Registry) Devices() []*Device { return slices.Clone(r.devices) }

// Lookup returns a configured device. Unknown IDs map to DEVICE_NOT_FOUND.
func (r *Registry) Lookup(id string) (*Device, error) {
	if d := r.byID[id]; d != nil {
		return d, nil
	}
	return nil, ErrNotFound
}

// Subscription returns the nonempty, sorted, deduplicated entity filter.
func (r *Registry) Subscription() []string { return slices.Clone(r.entities) }

// Dependents returns the IDs, in configuration order, of devices that must
// be remapped when the entity changes. Unconfigured entities return nil.
func (r *Registry) Dependents(entity string) []string {
	return slices.Clone(r.dependents[entity])
}
