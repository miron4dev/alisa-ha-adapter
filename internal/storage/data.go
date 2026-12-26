package storage

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

// Digest holds exactly 256 bits. JSON uses fixed-width lowercase hexadecimal strings.
type Digest [sha256.Size]byte

// MarshalText encodes the digest as 64 lowercase hexadecimal characters.
func (d Digest) MarshalText() ([]byte, error) { return hex.AppendEncode(nil, d[:]), nil }

// UnmarshalText decodes a fixed-width lowercase hexadecimal digest.
func (d *Digest) UnmarshalText(text []byte) error {
	if len(text) != hex.EncodedLen(len(d)) {
		return ErrInvalid
	}
	for _, b := range text {
		if (b < '0' || b > '9') && (b < 'a' || b > 'f') {
			return ErrInvalid
		}
	}
	_, err := hex.Decode(d[:], text)
	return err
}

// Data contains only durable application values. Requests and notifications
// belong to the single active grant and are removed with it. Times are Unix
// seconds except for fractional event timestamps.
type Data struct {
	Grant                *Grant                         `json:"grant,omitempty"`
	Approvals            map[string]thermostat.Approval `json:"approvals,omitempty"`
	Requests             []Request                      `json:"requests,omitempty"`
	Notifications        Notifications                  `json:"notifications"`
	BrokerInstallationFP Digest                         `json:"broker_installation_fp,omitzero"`
}

// MaxSpent is the per-family refresh replay limit. Never evict older entries.
const MaxSpent = 4096

// Grant stores the active link's binding and credential digests.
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

// GrantTransaction exposes a private copy of current credentials and the
// active link's persisted discovery descriptor fingerprint. Spent digests are
// read-only and stay outside Grant.Spent during the callback.
type GrantTransaction struct {
	Grant      *Grant
	Descriptor Digest
	history    []Digest
}

func newGrantTransaction(g *Grant, descriptor Digest) GrantTransaction {
	if g == nil {
		return GrantTransaction{}
	}
	current := *g
	current.Spent = nil
	return GrantTransaction{Grant: &current, Descriptor: descriptor, history: g.Spent}
}

// Full reports whether rotation would exceed the family limit.
func (tx GrantTransaction) Full() bool { return len(tx.history) >= MaxSpent }

// Spent checks every digest regardless of the position of a match.
func (tx GrantTransaction) Spent(candidate Digest) bool {
	match := 0
	for _, d := range tx.history {
		match |= subtle.ConstantTimeCompare(d[:], candidate[:])
	}
	return match == 1
}

// A rotation preserves the code binding and retires both current credentials.
// Grant.valid also rejects collisions with earlier spent refresh digests.
func (g *Grant) rotates(old *Grant) bool {
	reused := subtle.ConstantTimeCompare(g.Access[:], old.Access[:]) |
		subtle.ConstantTimeCompare(g.Access[:], old.Refresh[:]) |
		subtle.ConstantTimeCompare(g.Refresh[:], old.Access[:]) |
		subtle.ConstantTimeCompare(g.Refresh[:], old.Refresh[:])
	return reused == 0 && subtle.ConstantTimeCompare(g.ConsumedCode[:], old.ConsumedCode[:]) == 1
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

// Request records idempotent public action state for one Yandex request ID.
type Request struct {
	ID           Digest             `json:"id"`
	Payload      Digest             `json:"payload,omitzero"`
	Mapping      Digest             `json:"mapping,omitzero"`
	Expires      int64              `json:"expires"`
	ExpiresNanos int                `json:"expires_nanos,omitzero"`
	Pending      bool               `json:"pending,omitzero"`
	Discarded    bool               `json:"discarded,omitzero"`
	Results      map[string]Outcome `json:"results,omitempty"`
}

// Outcome is a persisted Yandex per-device result code.
type Outcome string

// Notifications stores the callback queue and accepted device projections.
type Notifications struct {
	Descriptor Digest                      `json:"descriptor"`
	Accepted   map[string]MappedProjection `json:"accepted,omitempty"`
	Queue      []Notification              `json:"queue,omitempty"`
	Lost       uint64                      `json:"lost"`
}

// MappedProjection keeps the original device fingerprint with a reading
// when it moves from the delivery queue to the last accepted state.
type MappedProjection struct {
	Mapping    string     `json:"mapping"`
	Projection Projection `json:"projection"`
}

// Notification is one queued Yandex state callback delivery.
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
	return NewNotificationWithMapping(d.ID(), d.Fingerprint(), at, p)
}

// NewNotificationWithMapping binds a projection to a device ID and explicit
// mapping fingerprint (used in Broker mode where mapping_fp comes from Broker).
func NewNotificationWithMapping(deviceID, mapping string, at float64, p Projection) Notification {
	return Notification{
		Time: at, Device: deviceID,
		MappedProjection: MappedProjection{Mapping: mapping, Projection: p},
	}
}

// Projection is the exposed device state, never an HA snapshot.
// Numeric readings use lossless json.Number so /query and /callback/state
// never drift on floating-point formatting.
type Projection struct {
	Online      bool        `json:"online"`
	Target      json.Number `json:"target,omitzero"`
	Temperature json.Number `json:"temperature,omitzero"`
	Humidity    json.Number `json:"humidity,omitzero"`
	CO2         json.Number `json:"co2,omitzero"`
}

func validOptionalNumber(n json.Number) bool {
	if n == "" {
		return true
	}
	if len(n) > 64 {
		return false
	}
	f, err := strconv.ParseFloat(string(n), 64)
	return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
}

func (p Projection) valid() bool {
	return validOptionalNumber(p.Target) &&
		validOptionalNumber(p.Temperature) &&
		validOptionalNumber(p.Humidity) &&
		validOptionalNumber(p.CO2)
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

type limitedCounter struct {
	remaining int
}

func (w *limitedCounter) Write(p []byte) (int, error) {
	if len(p) > w.remaining {
		return 0, ErrData
	}
	w.remaining -= len(p)
	return len(p), nil
}

// Stream JSON sizing into a bounded counter so rejecting an oversized section
// never allocates a combined JSON buffer.
func fitsJSON(value any, limit int) bool {
	w := limitedCounter{remaining: limit}
	return jsonv2.MarshalWrite(&w, value) == nil
}

func (d Data) valid() bool {
	if len(d.Approvals) > device.MaxDevices || !fitsJSON(d.Approvals, 1<<20) {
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
		g.ConsumedCode == zero || g.AccessExpires <= 0 || g.RefreshExpires <= 0 || len(g.Spent) > MaxSpent {
		return false
	}
	// Credentials within the same grant generation must occupy distinct roles.
	if g.Access == g.Refresh || g.Access == g.ConsumedCode || g.Refresh == g.ConsumedCode {
		return false
	}
	seen := make(map[Digest]bool, len(g.Spent))
	for _, digest := range g.Spent {
		if digest == zero || digest == g.Refresh || digest == g.Access || digest == g.ConsumedCode || seen[digest] {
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
		if r.ID == zero || seen[r.ID] || r.Expires <= 0 || r.ExpiresNanos < 0 || r.ExpiresNanos >= 1e9 || len(r.Results) > device.MaxDevices {
			return false
		}
		seen[r.ID] = true
		if r.Discarded {
			if r.Pending || r.Payload != zero || r.Mapping != zero || len(r.Results) != 0 {
				return false
			}
			continue
		}
		if r.Payload == zero || r.Mapping == zero {
			return false
		}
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
	return fitsJSON(requests, 8<<20)
}

func (n Notifications) valid() bool {
	if len(n.Queue) > 1024 || len(n.Accepted) > device.MaxDevices {
		return false
	}
	for id, accepted := range n.Accepted {
		if !validID(id) || !validFingerprint(accepted.Mapping) || !accepted.Projection.valid() {
			return false
		}
	}
	for _, event := range n.Queue {
		if !validID(event.Device) || event.Time <= 0 || !validFingerprint(event.Mapping) || !event.Projection.valid() {
			return false
		}
	}
	return fitsJSON(n.Queue, 4<<20)
}

func cloneProjection(p Projection) Projection {
	return p
}

func cloneGrant(g *Grant) *Grant {
	if g == nil {
		return nil
	}
	cp := *g
	cp.Spent = slices.Clone(g.Spent)
	return &cp
}

func cloneSnapshot(v Snapshot) Snapshot {
	out := Snapshot{
		Version:        v.Version,
		InstallationID: v.InstallationID,
		Revision:       v.Revision,
		Data: Data{
			Grant:                cloneGrant(v.Data.Grant),
			Approvals:            maps.Clone(v.Data.Approvals),
			BrokerInstallationFP: v.Data.BrokerInstallationFP,
			Notifications: Notifications{
				Descriptor: v.Data.Notifications.Descriptor,
				Lost:       v.Data.Notifications.Lost,
			},
		},
	}
	if v.Data.Requests != nil {
		out.Data.Requests = make([]Request, len(v.Data.Requests))
		for i, req := range v.Data.Requests {
			req.Results = maps.Clone(req.Results)
			out.Data.Requests[i] = req
		}
	}
	if v.Data.Notifications.Accepted != nil {
		out.Data.Notifications.Accepted = make(map[string]MappedProjection, len(v.Data.Notifications.Accepted))
		for k, mp := range v.Data.Notifications.Accepted {
			mp.Projection = cloneProjection(mp.Projection)
			out.Data.Notifications.Accepted[k] = mp
		}
	}
	if v.Data.Notifications.Queue != nil {
		out.Data.Notifications.Queue = make([]Notification, len(v.Data.Notifications.Queue))
		for i, n := range v.Data.Notifications.Queue {
			n.Projection = cloneProjection(n.Projection)
			out.Data.Notifications.Queue[i] = n
		}
	}
	return out
}
