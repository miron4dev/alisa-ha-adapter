package app

import (
	"context"
	"crypto/sha256"
	"log/slog"
	"maps"
	"sync/atomic"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
	"github.com/miron4dev/alisa-ha-adapter/internal/yandex"
)

type adapter struct {
	reg    *device.Registry
	ha     *homeassistant.Client
	store  *storage.Store
	public *yandex.Server
	log    *slog.Logger
	status atomic.Pointer[observation]
	// Only startup and the stream monitor update the committed limits.
	saved map[string]thermostat.Approval
}

// The installation digest has fixed width. The validated origin and client
// identifiers cannot contain NUL. Rotating secrets leaves the binding intact.
func binding(c *config.Config, id storage.Digest) storage.Digest {
	return sha256.Sum256(append(id[:], c.HomeAssistant.URL+"\x00"+c.Yandex.SkillID+"\x00"+c.Yandex.OAuthClientID...))
}

func (a *adapter) restore(c *config.Config) error {
	v, err := a.store.Read()
	if err != nil {
		return err
	}
	if g := v.Data.Grant; g != nil {
		key := binding(c, v.InstallationID)
		if key != g.Binding || g.RefreshExpires <= time.Now().Unix() {
			if err := a.store.Revoke(context.Background(), g.Generation); err != nil {
				return err
			}
		} else if _, err := a.store.PendingNotifications(key, g.Generation, a.reg); err != nil {
			return err
		}
	}
	a.saved = v.Data.Approvals
	if err := a.ha.RestoreApprovals(a.saved); err != nil {
		return err
	}
	return a.persistLimits()
}

// Rebuild from the approved ranges, never from unverified HA attributes.
// This also discards removed bindings and explicitly revised limits.
func (a *adapter) persistLimits() error {
	next := make(map[string]thermostat.Approval)
	for _, d := range a.reg.Devices() {
		if approval, ok := a.ha.ThermostatApproval(d.ID()); ok {
			next[d.ID()] = approval
		}
	}
	if maps.Equal(next, a.saved) {
		return nil
	}
	if err := a.store.Update(func(data *storage.Data) error {
		data.Approvals = next
		return nil
	}); err != nil {
		return err
	}
	a.saved = next
	return nil
}
