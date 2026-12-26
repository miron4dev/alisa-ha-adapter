package homeassistant

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/miron4dev/alisa-ha-adapter/internal/haentity"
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

func (s state) entity() haentity.Entity {
	return haentity.Entity{State: *s.State, Attributes: s.Attributes}
}

// TemperatureUnit reads only the installation unit used by climate entities.
// The rest of /api/config can include private installation details.
func (c *Client) TemperatureUnit(ctx context.Context) (string, error) {
	ctx, cancel := WithBudget(ctx)
	defer cancel()
	var cfg struct {
		Units struct {
			Temperature string `json:"temperature"`
		} `json:"unit_system"`
	}
	err := c.requestJSON(ctx, http.MethodGet, "/api/config", nil, &cfg, nil)
	if errors.Is(err, ErrMissing) {
		return "", ErrStatus // No entity was requested.
	}
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if cfg.Units.Temperature == "" {
		return "", ErrResponse
	}
	return cfg.Units.Temperature, nil
}

// Read fetches one configured entity for validation or targeted readback.
// A successful read says nothing about stream freshness or compatibility.
func (c *Client) Read(ctx context.Context, id string) (haentity.Entity, error) {
	ctx, cancel := WithBudget(ctx)
	defer cancel()
	e, err := c.readState(ctx, id, nil)
	if err != nil {
		return haentity.Entity{}, err
	}
	if err := ctx.Err(); err != nil {
		return haentity.Entity{}, err
	}
	return e, nil
}

// readState preserves validated bounds from both preliminary and confirming
// GETs even on cancellation. The caller owns the budget and success decision.
func (c *Client) readState(ctx context.Context, id string, guard *actionGuard) (haentity.Entity, error) {
	if len(c.registry.Dependents(id)) == 0 {
		return haentity.Entity{}, ErrDenied
	}
	var s state
	if err := c.requestJSON(ctx, http.MethodGet, "/api/states/"+id, nil, &s, guard); err != nil {
		return haentity.Entity{}, err
	}
	if !s.valid() || s.EntityID != id {
		return haentity.Entity{}, ErrResponse
	}
	return s.entity(), nil
}
