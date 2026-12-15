package climate

import (
	"errors"
	"slices"
	"sync"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
)

// ErrNotSensor means the device is not a room climate sensor.
var ErrNotSensor = errors.New("not a room climate sensor")

// Status is a device availability reported to Yandex.
type Status string

const (
	Online  Status = "online"
	Offline Status = "offline"
)

// Change is what one state callback must carry for the sensor. A change
// with no status and no measurements needs no callback.
type Change struct {
	// Status is set on the first update and on each availability transition.
	Status Status
	// Measurements lists, in publication order, every valid property when
	// the status is set and otherwise each property that recovered or
	// changed its rounded value. Values come from the state served to queries.
	Measurements []Measurement
}

// Empty reports whether the change needs no callback.
func (c Change) Empty() bool { return c.Status == "" && len(c.Measurements) == 0 }

// Tracker keeps one room sensor's last normalized state and reports what
// each update changes. The HA stream calls Update while queries call State
// concurrently, so queries and callbacks always serve the same result. The
// source selection is kept apart and never affects what is published.
type Tracker struct {
	device *device.Device

	mu        sync.RWMutex
	known     bool // false until the first update
	state     State
	selection []Selection
}

// NewTracker starts tracking a room sensor. Until the first update the
// sensor is offline.
func NewTracker(d *device.Device) (*Tracker, error) {
	if d == nil || d.Type() != device.ClimateSensor {
		return nil, ErrNotSensor
	}
	return &Tracker{device: d}, nil
}

// Update maps the snapshot, keeps the result for queries and returns the
// change to publish. Pass nil when no current snapshot exists: the sensor
// goes offline until a new one arrives. Only published values and
// availability are compared, so changes to an unused fallback and switches
// between sources with equal rounded values report nothing. A property that
// recovers is reported even at its previous value. The first update reports
// the complete state, so callers can reconcile it with what Yandex accepted.
func (t *Tracker) Update(s *Snapshot) Change {
	t.mu.Lock()
	defer t.mu.Unlock()
	next, selection := Map(t.device, s)
	c := t.diff(next)
	t.known, t.state, t.selection = true, next, selection
	return c
}

func (t *Tracker) diff(next State) Change {
	if !t.known || t.state.Online() != next.Online() {
		c := Change{Status: Offline, Measurements: slices.Clone(next.Measurements)}
		if next.Online() {
			c.Status = Online
		}
		return c
	}
	var c Change
	for _, m := range next.Measurements {
		// The last state omits a lost property, so its recovery always counts.
		if v, ok := t.state.Value(m.Property); !ok || v != m.Value {
			c.Measurements = append(c.Measurements, m)
		}
	}
	return c
}

// State returns the state served to queries: the result of the last update.
func (t *Tracker) State() State {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return State{slices.Clone(t.state.Measurements)}
}

// Selection returns the local source selection of the last update.
func (t *Tracker) Selection() []Selection {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := slices.Clone(t.selection)
	for i := range out {
		out[i].Sources = slices.Clone(out[i].Sources)
	}
	return out
}
