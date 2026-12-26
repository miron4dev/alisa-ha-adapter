package app

import (
	"context"
	"crypto/sha256"
	"log/slog"
	"maps"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/broker"
	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
	"github.com/miron4dev/alisa-ha-adapter/internal/yandex"
)

type adapter struct {
	cfg                *config.Config
	reg                *device.Registry
	ha                 *homeassistant.Client
	broker             *broker.Client
	brokerState        *brokerRuntimeState
	store              *storage.Store
	adapterInstallID   storage.Digest
	identity           storage.Digest
	grants             *oauth.Service
	public             *yandex.Server
	log                *slog.Logger
	status             atomic.Pointer[observation]
	brokerReloadFailed atomic.Bool

	actions sync.Map // actionKey -> completion channel
	savedMu sync.Mutex
	saved   map[string]thermostat.Approval

	descriptorMu      sync.Mutex
	discoveryMu       sync.Mutex
	signaledDiscovery storage.Digest
	onDiscoveryChange func(storage.Digest)
}

// The installation digest has fixed width. The validated origin and client
// identifiers cannot contain NUL. Rotating secrets leaves the binding intact.
func binding(c *config.Config, id storage.Digest) storage.Digest {
	return sha256.Sum256(append(id[:], c.HomeAssistant.URL+"\x00"+c.Yandex.SkillID+"\x00"+c.Yandex.OAuthClientID...))
}

func (a *adapter) restore(ctx context.Context, c *config.Config) error {
	a.cfg = c
	v, err := a.store.Read(ctx)
	if err != nil {
		return err
	}
	a.adapterInstallID = v.InstallationID
	if c.UsesBroker() {
		if a.brokerState == nil {
			a.brokerState = newBrokerRuntimeState()
		}
		if v.Data.BrokerInstallationFP != (storage.Digest{}) {
			a.identity = brokerBinding(c, v.InstallationID, v.Data.BrokerInstallationFP)
			a.brokerState.mu.Lock()
			a.brokerState.installFP = v.Data.BrokerInstallationFP
			a.brokerState.binding = a.identity
			a.brokerState.mu.Unlock()
		}
		if g := v.Data.Grant; g != nil {
			if a.identity == (storage.Digest{}) || a.identity != g.Binding || g.RefreshExpires <= time.Now().Unix() {
				if err := a.store.Revoke(ctx, g.Generation); err != nil {
					return err
				}
			}
		}
		if len(v.Data.Requests) > 0 {
			if err := a.restoreActions(ctx); err != nil {
				return err
			}
		}
		a.savedMu.Lock()
		a.saved = maps.Clone(v.Data.Approvals)
		restored := maps.Clone(a.saved)
		a.savedMu.Unlock()
		if a.broker != nil {
			a.broker.RestoreApprovals(restored)
		}
		return nil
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
	if len(v.Data.Requests) > 0 {
		if err := a.restoreActions(ctx); err != nil {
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
	_, _, err = a.syncLimits(ctx)
	return err
}

// syncLimits persists approved ranges from the live thermostat layer and
// returns an isolated copy of the saved approvals. It also discards removed
// bindings and explicitly revised limits.
func (a *adapter) syncLimits(ctx context.Context) (map[string]thermostat.Approval, bool, error) {
	a.savedMu.Lock()
	defer a.savedMu.Unlock()
	next := make(map[string]thermostat.Approval)
	for _, d := range a.reg.Devices() {
		var approval thermostat.Approval
		var ok bool
		if a.broker != nil {
			approval, ok = a.broker.ThermostatApproval(d.ID())
		} else if a.ha != nil {
			approval, ok = a.ha.ThermostatApproval(d.ID())
		}
		if ok {
			next[d.ID()] = approval
		}
	}
	if maps.Equal(next, a.saved) {
		return maps.Clone(a.saved), false, nil
	}
	if err := a.store.Update(ctx, func(data *storage.Data) error {
		data.Approvals = next
		return nil
	}); err != nil {
		return nil, false, err
	}
	a.saved = next
	return maps.Clone(a.saved), true, nil
}

// persistLimits commits narrowed approvals and signals visible descriptor
// changes to delivery when linked.
func (a *adapter) persistLimits(ctx context.Context) error {
	approvals, changed, err := a.syncLimits(ctx)
	if err != nil {
		return err
	}
	if changed && ctx.Err() == nil {
		a.checkDiscoveryChange(ctx, approvals)
	}
	return nil
}

func (a *adapter) savedApprovals() map[string]thermostat.Approval {
	a.savedMu.Lock()
	defer a.savedMu.Unlock()
	return maps.Clone(a.saved)
}

func (a *adapter) savedApproval(id string) thermostat.Approval {
	a.savedMu.Lock()
	defer a.savedMu.Unlock()
	return a.saved[id]
}

// checkDiscoveryChange compares the current compiled discovery fingerprint
// against the persisted per-link baseline and signals delivery once per
// distinct visible change.
func (a *adapter) checkDiscoveryChange(ctx context.Context, approvals map[string]thermostat.Approval) {
	v, err := a.store.Read(ctx)
	if err != nil || v.Data.Grant == nil || v.Data.Grant.RefreshExpires <= time.Now().Unix() || v.Data.Notifications.Descriptor == (storage.Digest{}) {
		a.discoveryMu.Lock()
		a.signaledDiscovery = storage.Digest{}
		a.discoveryMu.Unlock()
		return
	}
	fp, err := a.reg.DiscoveryFingerprint(thermostat.Ranges(a.reg, approvals))
	if err != nil {
		return
	}
	if fp == v.Data.Notifications.Descriptor {
		a.discoveryMu.Lock()
		a.signaledDiscovery = storage.Digest{}
		a.discoveryMu.Unlock()
		return
	}
	a.discoveryMu.Lock()
	if fp == a.signaledDiscovery {
		a.discoveryMu.Unlock()
		return
	}
	a.signaledDiscovery = fp
	cb := a.onDiscoveryChange
	a.discoveryMu.Unlock()
	if a.log != nil {
		a.log.Info("discovery_changed")
	}
	if cb != nil {
		cb(fp)
	}
}
