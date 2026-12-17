package storage

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"regexp"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

// Digest holds exactly 256 bits. JSON uses fixed-width hexadecimal strings.
type Digest [sha256.Size]byte

func (d Digest) MarshalText() ([]byte, error) { return hex.AppendEncode(nil, d[:]), nil }

func (d *Digest) UnmarshalText(text []byte) error {
	if len(text) != hex.EncodedLen(len(d)) {
		return ErrInvalid
	}
	_, err := hex.Decode(d[:], text)
	return err
}

// Data contains only durable application values. Requests and notifications
// belong to the single active grant and are removed with it. Times are Unix
// seconds except for fractional event timestamps.
type Data struct {
	Grant         *Grant                         `json:"grant,omitempty"`
	Approvals     map[string]thermostat.Approval `json:"approvals,omitempty"`
	Requests      []Request                      `json:"requests,omitempty"`
	Notifications Notifications                  `json:"notifications"`
}

// Binding fingerprints the installation, HA origin, skill and OAuth client.
// Only credential digests survive a restart.
type Grant struct {
	Binding        Digest   `json:"binding"`
	Generation     Digest   `json:"generation"`
	Access         Digest   `json:"access"`
	AccessExpires  int64    `json:"access_expires"`
	Refresh        Digest   `json:"refresh"`
	RefreshExpires int64    `json:"refresh_expires"`
	ConsumedCode   Digest   `json:"consumed_code"`
	Spent          []Digest `json:"spent,omitempty"`
}

// A credential from the previous family cannot acquire a new role or
// become active again, including a refresh token that was already spent.
func (g *Grant) reusesCredential(old *Grant) bool {
	matches := func(d Digest) int {
		return subtle.ConstantTimeCompare(d[:], g.Access[:]) |
			subtle.ConstantTimeCompare(d[:], g.Refresh[:]) |
			subtle.ConstantTimeCompare(d[:], g.ConsumedCode[:])
	}
	reused := matches(old.Access) | matches(old.Refresh) | matches(old.ConsumedCode)
	for _, spent := range old.Spent {
		reused |= matches(spent)
	}
	return reused != 0
}

type Request struct {
	ID      Digest             `json:"id"`
	Payload Digest             `json:"payload"`
	Mapping Digest             `json:"mapping"`
	Expires int64              `json:"expires"`
	Pending bool               `json:"pending"`
	Results map[string]Outcome `json:"results,omitempty"`
}

type Outcome string

type Notifications struct {
	Descriptor Digest                      `json:"descriptor"`
	Accepted   map[string]MappedProjection `json:"accepted,omitempty"`
	Queue      []Notification              `json:"queue,omitempty"`
	Lost       uint64                      `json:"lost"`
}

// MappedProjection keeps the original device fingerprint with a reading
// when it moves from the delivery queue to the last accepted state.
type MappedProjection struct {
	Mapping    string `json:"mapping"`
	Projection `json:"projection"`
}

type Notification struct {
	Time   float64 `json:"time"`
	Device string  `json:"device"`
	MappedProjection
	Attempts uint32 `json:"attempts"`
	RetryAt  int64  `json:"retry_at"`
}

// NewNotification binds the projection to the device that produced it.
// Retain the original fingerprint when scheduling a retry.
func NewNotification(d *device.Device, at float64, p Projection) Notification {
	return Notification{
		Time: at, Device: d.ID(),
		MappedProjection: MappedProjection{Mapping: d.Fingerprint(), Projection: p},
	}
}

// Projection is the exposed device state, never an HA snapshot.
type Projection struct {
	Online      bool     `json:"online"`
	Target      *float64 `json:"target,omitempty"`
	Temperature *float64 `json:"temperature,omitempty"`
	Humidity    *float64 `json:"humidity,omitempty"`
	CO2         *float64 `json:"co2,omitempty"`
}

var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)

func validID(id string) bool {
	return len(id) <= device.MaxResponse && identifier.MatchString(id)
}

func validFingerprint(value string) bool {
	var digest Digest
	return digest.UnmarshalText([]byte(value)) == nil && digest != (Digest{}) &&
		hex.EncodeToString(digest[:]) == value
}

// Charge each entry separately so rejecting a batch never requires
// constructing an arbitrarily large combined JSON array.
func fitsArray[T any](items []T, limit int) bool {
	remaining := limit - 1 // opening bracket, then one comma or closing bracket per item
	for _, item := range items {
		encoded, err := json.Marshal(item)
		remaining -= len(encoded) + 1
		if err != nil || remaining < 0 {
			return false
		}
	}
	return true
}

func (d Data) valid() bool {
	if len(d.Approvals) > device.MaxDevices {
		return false
	}
	if data, err := json.Marshal(d.Approvals); err != nil || len(data) > 1<<20 {
		return false
	}
	for id, a := range d.Approvals {
		if !validID(id) {
			return false
		}
		if _, err := a.Validate(a.Limits); err != nil {
			return false
		}
	}
	n := d.Notifications
	if d.Grant == nil {
		return len(d.Requests) == 0 && len(n.Queue) == 0 && len(n.Accepted) == 0 && n.Descriptor == (Digest{}) && n.Lost == 0
	}
	return d.Grant.valid() && validRequests(d.Requests) && n.valid()
}

func (g *Grant) valid() bool {
	zero := Digest{}
	if g.Binding == zero || g.Generation == zero || g.Access == zero || g.Refresh == zero ||
		g.ConsumedCode == zero || g.AccessExpires <= 0 || g.RefreshExpires <= 0 || len(g.Spent) > 4096 {
		return false
	}
	seen := make(map[Digest]bool, len(g.Spent))
	for _, digest := range g.Spent {
		if digest == zero || digest == g.Refresh || seen[digest] {
			return false
		}
		seen[digest] = true
	}
	return true
}

func validRequests(requests []Request) bool {
	if len(requests) > 1024 {
		return false
	}
	zero := Digest{}
	seen := make(map[Digest]bool, len(requests))
	for _, r := range requests {
		if r.ID == zero || seen[r.ID] || r.Payload == zero || r.Mapping == zero || r.Expires <= 0 || len(r.Results) > device.MaxDevices {
			return false
		}
		seen[r.ID] = true
		for id, outcome := range r.Results {
			if !validID(id) {
				return false
			}
			switch outcome {
			case "DONE", "DEVICE_UNREACHABLE", "DEVICE_NOT_FOUND", "INVALID_ACTION", "INVALID_VALUE", "DEVICE_OFF", "DEVICE_BUSY", "INTERNAL_ERROR":
			default:
				return false
			}
		}
	}
	return fitsArray(requests, 8<<20)
}

func (n Notifications) valid() bool {
	if len(n.Queue) > 1024 || len(n.Accepted) > device.MaxDevices {
		return false
	}
	for id, accepted := range n.Accepted {
		if !validID(id) || !validFingerprint(accepted.Mapping) {
			return false
		}
	}
	for _, event := range n.Queue {
		if !validID(event.Device) || event.Time <= 0 || !validFingerprint(event.Mapping) {
			return false
		}
	}
	return fitsArray(n.Queue, 4<<20)
}
