package app

import (
	"context"
	"crypto/sha256"
	"log/slog"
	"maps"
	"sync"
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
	reg      *device.Registry
	ha       *homeassistant.Client
	store    *storage.Store
	identity storage.Digest
	public   *yandex.Server
	log      *slog.Logger
	status   atomic.Pointer[observation]
	savedMu  sync.Mutex
	saved    map[string]thermostat.Approval
}

// The installation digest has fixed width. The validated origin and client
// identifiers cannot contain NUL. Rotating secrets leaves the binding intact.
func binding(c *config.Config, id storage.Digest) storage.Digest {
	return sha256.Sum256(append(id[:], c.HomeAssistant.URL+"\x00"+c.Yandex.SkillID+"\x00"+c.Yandex.OAuthClientID...))
}

func (a *adapter) restore(ctx context.Context, c *config.Config) error {
	v, err := a.store.Read(ctx)
	if err != nil {
		return err
	}
	a.identity = binding(c, v.InstallationID)
	if g := v.Data.Grant; g != nil {
		if a.identity != g.Binding || g.RefreshExpires <= time.Now().Unix() {
			if err := a.store.Revoke(ctx, g.Generation); err != nil {
				return err
			}
		} else if _, err := a.store.PendingNotifications(ctx, a.identity, g.Generation, a.reg); err != nil {
			return err
		}
	}
	a.savedMu.Lock()
	a.saved = maps.Clone(v.Data.Approvals)
	restored := maps.Clone(a.saved)
	a.savedMu.Unlock()
	if err := a.ha.RestoreApprovals(restored); err != nil {
		return err
	}
	return a.persistLimits(ctx)
}

// Rebuild from the approved ranges, never from unverified HA attributes.
// This also discards removed bindings and explicitly revised limits.
func (a *adapter) persistLimits(ctx context.Context) error {
	a.savedMu.Lock()
	defer a.savedMu.Unlock()
	next := make(map[string]thermostat.Approval)
	for _, d := range a.reg.Devices() {
		if approval, ok := a.ha.ThermostatApproval(d.ID()); ok {
			next[d.ID()] = approval
		}
	}
	if maps.Equal(next, a.saved) {
		return nil
	}
	if err := a.store.Update(ctx, func(data *storage.Data) error {
		data.Approvals = next
		return nil
	}); err != nil {
		return err
	}
	a.saved = next
	return nil
}

func (a *adapter) savedApproval(id string) thermostat.Approval {
	a.savedMu.Lock()
	defer a.savedMu.Unlock()
	return a.saved[id]
}
