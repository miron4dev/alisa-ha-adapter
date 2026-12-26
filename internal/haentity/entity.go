// Package haentity defines device-agnostic Home Assistant entity and snapshot
// representations shared by the HA transport client and per-device mappers
// (climate sensors, thermostats, and future device types) without coupling
// transport code to any specific device package.
package haentity

import (
	"bytes"
	"encoding/json"
)

// Entity is one HA entity in a snapshot, in the shape of an HA state object.
type Entity struct {
	// State is the entity state exactly as HA reports it.
	State string `json:"state"`
	// Attributes keeps each raw JSON value, so numbers retain their exact decimal text.
	Attributes map[string]json.RawMessage `json:"attributes"`
}

// Clone returns a deep copy of the entity and all raw attribute slices.
func (e Entity) Clone() Entity {
	if e.Attributes == nil {
		return Entity{State: e.State}
	}
	attrs := make(map[string]json.RawMessage, len(e.Attributes))
	for k, v := range e.Attributes {
		attrs[k] = bytes.Clone(v)
	}
	return Entity{State: e.State, Attributes: attrs}
}

// Snapshot is a current, immutable view of HA from one connection. Device
// mappers only read it and retain nothing. Pass nil when no current snapshot
// exists (for example after a disconnect) so earlier data never counts as live.
type Snapshot struct {
	// TemperatureUnit is HA's configured temperature unit for this connection.
	TemperatureUnit string
	// Entities maps entity IDs to their state. A removed entity is absent.
	Entities map[string]Entity
}
