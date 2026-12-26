package device

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"regexp"
	"strings"
)

const (
	// MaxResponse bounds every Yandex JSON response. Counting bytes rather
	// than characters keeps non-ASCII names on the safe side of the limit.
	MaxResponse = 5000
	// UserID is the fixed single-household user reported to Yandex.
	UserID = "owner"
	// MaxRequestID matches the request ID limit enforced on public requests.
	MaxRequestID = 128
	// maxDecimal bounds each range number so preflight can assume its width.
	maxDecimal = 16
)

var (
	// ErrNoDescriptor means a thermostat has no validated range yet. Discovery fails with 500.
	ErrNoDescriptor = errors.New("thermostat range not validated")
	// ErrTooLarge means the response would exceed MaxResponse.
	ErrTooLarge     = errors.New("discovery response exceeds 5000 bytes")
	errInvalidRange = errors.New("invalid thermostat range")
	decimal         = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?$`)
)

// Range is the effective thermostat range validated by the thermostat mapper,
// as exact decimals of at most 16 characters each.
type Range struct {
	Min, Max, Precision string
}

func (r Range) valid() bool {
	var v [3]*big.Rat
	for i, s := range []string{r.Min, r.Max, r.Precision} {
		if len(s) > maxDecimal || !decimal.MatchString(s) {
			return false
		}
		v[i], _ = new(big.Rat).SetString(s)
	}
	minVal, maxVal, step := v[0], v[1], v[2]
	return maxVal.Cmp(minVal) > 0 && step.Sign() > 0 && step.Cmp(new(big.Rat).Sub(maxVal, minVal)) <= 0
}

// Ranges supplies the current effective range of each thermostat by device ID.
type Ranges func(id string) (Range, bool)

// Descriptor is one device in GET /v1.0/user/devices. It carries no HA
// entity IDs, attributes or manufacturer information.
type Descriptor struct {
	ID           string       `json:"id"`
	Name         string       `json:"name"`
	Room         string       `json:"room"`
	Type         Type         `json:"type"`
	Capabilities []Capability `json:"capabilities,omitempty"`
	Properties   []FloatProp  `json:"properties,omitempty"`
	StatusInfo   StatusInfo   `json:"status_info"`
}

// StatusInfo advertises Yandex Smart Home status reporting capability.
type StatusInfo struct {
	Reportable bool `json:"reportable"`
}

// Capability is a Yandex Smart Home capability descriptor.
// Parameters holds the capability-specific payload (e.g., RangeParameters) or
// nil for parameterless capabilities such as on_off.
type Capability struct {
	Type        string `json:"type"`
	Retrievable bool   `json:"retrievable"`
	Reportable  bool   `json:"reportable"`
	Parameters  any    `json:"parameters,omitempty"`
}

// RangeParameters describes the unit, random-access mode, and bounds of a range capability.
type RangeParameters struct {
	Instance     Property    `json:"instance"`
	Unit         string      `json:"unit"`
	RandomAccess bool        `json:"random_access"`
	Range        RangeValues `json:"range"`
}

// RangeValues encodes the decimals as JSON numbers without float rounding.
type RangeValues struct {
	Min       json.Number `json:"min"`
	Max       json.Number `json:"max"`
	Precision json.Number `json:"precision"`
}

// FloatProp is a Yandex Smart Home float property descriptor.
type FloatProp struct {
	Type        string          `json:"type"`
	Retrievable bool            `json:"retrievable"`
	Reportable  bool            `json:"reportable"`
	Parameters  FloatParameters `json:"parameters"`
}

// FloatParameters identifies the instance and unit of a float property.
type FloatParameters struct {
	Instance Property `json:"instance"`
	Unit     string   `json:"unit"`
}

// Descriptor builds the device's discovery entry. A thermostat requires a
// validated range; a sensor advertises only its configured properties.
func (d *Device) Descriptor(ranges Ranges) (Descriptor, error) {
	out := Descriptor{ID: d.id, Name: d.name, Room: d.room, Type: d.typ, StatusInfo: StatusInfo{true}}
	if d.typ == Thermostat {
		if ranges == nil {
			return Descriptor{}, ErrNoDescriptor
		}
		rg, ok := ranges(d.id)
		if !ok {
			return Descriptor{}, ErrNoDescriptor
		}
		if !rg.valid() {
			return Descriptor{}, errInvalidRange
		}
		out.Capabilities = []Capability{{
			Type: rangeCapability, Retrievable: true, Reportable: true,
			Parameters: RangeParameters{
				Instance: Temperature, Unit: Temperature.Unit().Yandex, RandomAccess: true,
				Range: RangeValues{json.Number(rg.Min), json.Number(rg.Max), json.Number(rg.Precision)},
			},
		}}
	}
	for _, r := range d.readings {
		out.Properties = append(out.Properties, FloatProp{
			Type: floatProperty, Retrievable: true, Reportable: true,
			Parameters: FloatParameters{r.Property, r.Property.Unit().Yandex},
		})
	}
	return out, nil
}

type discoveryPayload struct {
	UserID  string       `json:"user_id"`
	Devices []Descriptor `json:"devices"`
}

func (r *Registry) discoveryPayload(ranges Ranges) (discoveryPayload, error) {
	out := discoveryPayload{
		UserID:  UserID,
		Devices: make([]Descriptor, 0, len(r.devices)),
	}
	for _, d := range r.devices {
		desc, err := d.Descriptor(ranges)
		if err != nil {
			return discoveryPayload{}, err
		}
		out.Devices = append(out.Devices, desc)
	}
	return out, nil
}

func encodeNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Discovery encodes the complete GET /v1.0/user/devices response in
// configuration order, or fails without truncating when it is too large.
func (r *Registry) Discovery(requestID string, ranges Ranges) ([]byte, error) {
	out, _, err := r.DiscoveryWithFingerprint(requestID, ranges)
	return out, err
}

// DiscoveryWithFingerprint encodes GET /v1.0/user/devices and returns the
// SHA-256 fingerprint of its visible payload (excluding request_id) from one
// consistent evaluation of ranges.
func (r *Registry) DiscoveryWithFingerprint(requestID string, ranges Ranges) ([]byte, [sha256.Size]byte, error) {
	payload, err := r.discoveryPayload(ranges)
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	payloadRaw, err := encodeNoEscape(payload)
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	out, err := encodeNoEscape(struct {
		RequestID string           `json:"request_id"`
		Payload   discoveryPayload `json:"payload"`
	}{requestID, payload})
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	if len(out) > MaxResponse {
		return nil, [sha256.Size]byte{}, ErrTooLarge
	}
	return out, sha256.Sum256(payloadRaw), nil
}

// DiscoveryFingerprint returns the SHA-256 digest of the visible discovery
// payload (excluding request_id) for the given ranges. Only changes visible
// to Yandex (device list, order, names, rooms, types, properties, or effective
// thermostat ranges) change the fingerprint.
func (r *Registry) DiscoveryFingerprint(ranges Ranges) ([sha256.Size]byte, error) {
	payload, err := r.discoveryPayload(ranges)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	raw, err := encodeNoEscape(payload)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(raw), nil
}

var (
	widestRequestID = strings.Repeat(`\`, MaxRequestID)
	widestRange     = Range{
		Min:       "-" + strings.Repeat("9", maxDecimal-1),
		Max:       "-" + strings.Repeat("1", maxDecimal-1),
		Precision: "0." + strings.Repeat("1", maxDecimal-2),
	}
)

// preflight encodes discovery with the widest inputs the runtime can supply:
// a maximal request ID that escapes to twice its length and range numbers
// at the width limit. Passing here means no real discovery can be too large.
func (r *Registry) preflight() error {
	_, err := r.Discovery(widestRequestID, func(string) (Range, bool) { return widestRange, true })
	if errors.Is(err, ErrTooLarge) {
		return errors.New("devices: discovery response could exceed 5000 bytes")
	}
	return err
}
