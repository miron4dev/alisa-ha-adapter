package homeassistant

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
)

// Keep the exact decimal text of attributes. A present but unavailable
// entity still supplies metadata for live validation.
type state struct {
	EntityID   string                     `json:"entity_id"`
	State      *string                    `json:"state"`
	Attributes map[string]json.RawMessage `json:"attributes"`
}

func (s state) valid() bool {
	return s.EntityID != "" && s.State != nil && s.Attributes != nil
}

func (s state) entity() climate.Entity {
	return climate.Entity{State: *s.State, Attributes: s.Attributes}
}

// Read fetches one configured entity for validation or targeted readback.
// A successful read says nothing about stream freshness or compatibility.
func (c *Client) Read(ctx context.Context, id string) (climate.Entity, error) {
	if len(c.registry.Dependents(id)) == 0 {
		return climate.Entity{}, ErrDenied
	}
	var s state
	if err := c.request(ctx, http.MethodGet, "/api/states/"+id, nil, &s, nil); err != nil {
		return climate.Entity{}, err
	}
	if !s.valid() || s.EntityID != id {
		return climate.Entity{}, ErrResponse
	}
	return s.entity(), nil
}
