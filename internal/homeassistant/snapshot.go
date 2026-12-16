package homeassistant

import (
	"bytes"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"maps"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
)

// Snapshot is immutable. Its zero value represents a disconnected stream.
// A retained snapshot describes one event, not necessarily the latest one.
type Snapshot struct {
	generation int64
	entities   map[string]*climate.Entity
	revs       map[string]uint64      // monotonic control-field revision per entity
	events     map[string]entityEvent // semantic summary of entities touched in this event
}

// Generation identifies the subscription, or zero when no snapshot is current.
func (s Snapshot) Generation() int64 { return s.generation }

// Entity returns a private copy, including all raw attribute bytes.
func (s Snapshot) Entity(id string) (climate.Entity, bool) {
	e := s.entities[id]
	if e == nil {
		return climate.Entity{}, false
	}
	attrs := make(fields, len(e.Attributes))
	for k, v := range e.Attributes {
		attrs[k] = bytes.Clone(v)
	}
	return climate.Entity{State: e.State, Attributes: attrs}, true
}

// Climate gives the mapper an isolated view. The caller supplies the
// installation unit verified for this connection, never an assumed default.
func (s Snapshot) Climate(unit string) *climate.Snapshot {
	if s.entities == nil {
		return nil
	}
	entities := make(map[string]climate.Entity, len(s.entities))
	for id := range s.entities {
		entities[id], _ = s.Entity(id)
	}
	return &climate.Snapshot{TemperatureUnit: unit, Entities: entities}
}

// apply builds the whole next snapshot before publication. A nil previous
// snapshot requires a full "a" event. A configured entity absent from it is
// unavailable, never inherited from an earlier connection.
func apply(reg *device.Registry, previous *Snapshot, generation int64, data json.RawMessage) (*Snapshot, []string, error) {
	var event fields
	if jsonv2.Unmarshal(data, &event) != nil || len(event) == 0 {
		return nil, nil, ErrResponse
	}
	next := &Snapshot{
		generation: generation,
		entities:   make(map[string]*climate.Entity),
		revs:       make(map[string]uint64),
		events:     make(map[string]entityEvent),
	}
	if previous == nil {
		if len(event) != 1 || event["a"] == nil {
			return nil, nil, ErrResponse
		}
	} else {
		if generation != previous.generation {
			return nil, nil, ErrResponse
		}
		maps.Copy(next.entities, previous.entities)
		maps.Copy(next.revs, previous.revs)
	}

	touched := make(map[string]bool)
	affected := make(map[string]bool)
	for op, raw := range event {
		group, err := entries(op, raw)
		if err != nil {
			return nil, nil, err
		}
		for id, data := range group {
			devices := reg.Dependents(id)
			if len(devices) == 0 {
				continue
			}
			if touched[id] {
				return nil, nil, ErrResponse
			}
			touched[id] = true
			for _, d := range devices {
				affected[d] = true
			}
			if op == "r" {
				delete(next.entities, id)
				next.revs[id]++
				next.events[id] = entityEvent{controlChanged: true, targetReported: true}
				continue
			}
			var base *climate.Entity
			if op == "c" {
				base = next.entities[id]
				if base == nil {
					return nil, nil, ErrResponse
				}
			}
			entity, ev, err := compact(data, base)
			if err != nil {
				return nil, nil, err
			}
			next.entities[id] = entity
			if ev.controlChanged {
				next.revs[id]++
			}
			next.events[id] = ev
		}
	}
	if previous != nil && len(touched) == 0 {
		return previous, nil, nil
	}
	if next.size() > maxResponse {
		return nil, nil, ErrTooLarge
	}
	var ids []string
	for _, d := range reg.Devices() {
		if previous == nil || affected[d.ID()] {
			ids = append(ids, d.ID())
		}
	}
	return next, ids, nil
}

// Bound retained data even if successive patches keep adding attributes.
func (s Snapshot) size() int {
	n := 0
	for id, e := range s.entities {
		n += len(id) + len(e.State)
		for k, v := range e.Attributes {
			n += len(k) + len(v)
		}
	}
	return n
}

func entries(op string, data json.RawMessage) (fields, error) {
	var group fields
	switch op {
	case "a", "c":
		if jsonv2.Unmarshal(data, &group) != nil || group == nil {
			return nil, ErrResponse
		}
	case "r":
		var names []string
		if jsonv2.Unmarshal(data, &names) != nil || names == nil {
			return nil, ErrResponse
		}
		group = make(fields, len(names))
		for _, name := range names {
			if _, duplicate := group[name]; duplicate || name == "" {
				return nil, ErrResponse
			}
			group[name] = nil
		}
	default:
		return nil, ErrResponse
	}
	return group, nil
}
