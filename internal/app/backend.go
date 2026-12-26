package app

import (
	"context"

	"github.com/miron4dev/alisa-ha-adapter/internal/brokerclient"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

// deviceBackend abstracts the two upstream runtime modes (private direct HA vs
// segmented alisa-ha-broker) so handlers, health reporting, approval sync, and
// future Yandex Dialogs callbacks share one uniform boundary.
type deviceBackend interface {
	Run(ctx context.Context) error
	RestoreApprovals(approvals map[string]thermostat.Approval) error
	ThermostatApproval(deviceID string) (thermostat.Approval, bool)
	Confirmed() (storage.Digest, bool)
	CaptureQuery() func(id string) queryDevice
	PopulateHealth(h *report, obs *observation)
	ExecuteThermostatAction(ctx context.Context, id oauth.Identity, authorize homeassistant.Authorize, cmd *command) homeassistant.ActionResult
	OAuthHooks() (oauth.BrokerHooks, bool)
	ActionBindings() (storage.Digest, map[string]storage.Digest)
	CheckActionMapping(req storage.Request) error
	UsesBrokerMappings() bool
}

// up returns the active upstream backend. Direct-mode unit tests that construct
// adapter{ha: ...} directly fall back to directBackend seamlessly.
func (a *adapter) up() deviceBackend {
	if a.backend != nil {
		return a.backend
	}
	if a.broker != nil {
		return &brokerBackend{a: a, client: a.broker}
	}
	return &directBackend{a: a, ha: a.ha}
}

type directBackend struct {
	a  *adapter
	ha *homeassistant.Client
}

func (b *directBackend) Run(ctx context.Context) error { return b.a.monitor(ctx) }

func (b *directBackend) RestoreApprovals(approvals map[string]thermostat.Approval) error {
	if b.ha == nil {
		return nil
	}
	return b.ha.RestoreApprovals(approvals)
}

func (b *directBackend) ThermostatApproval(deviceID string) (thermostat.Approval, bool) {
	if b.ha == nil {
		return thermostat.Approval{}, false
	}
	return b.ha.ThermostatApproval(deviceID)
}

func (b *directBackend) Confirmed() (storage.Digest, bool) { return b.a.identity, true }

func (b *directBackend) CaptureQuery() func(id string) queryDevice {
	snap, unit := b.ha.LiveSnapshot()
	live := snap.Climate(unit)
	return func(id string) queryDevice { return b.a.mapQueryDevice(id, live) }
}

func (b *directBackend) PopulateHealth(h *report, obs *observation) {
	if obs != nil {
		h.Snapshot = obs.generation != 0 && obs.generation == b.ha.Snapshot().Generation()
		if !h.Snapshot {
			h.Sources = nil
		}
	}
	h.Connected, h.Credential = b.ha.StreamStatus()
	if h.Credential == "rejected" {
		h.Fault = "ha_unauthorized"
		h.Snapshot = false
		h.Sources = nil
	}
}

func (b *directBackend) ExecuteThermostatAction(ctx context.Context, _ oauth.Identity, authorize homeassistant.Authorize, cmd *command) homeassistant.ActionResult {
	return b.ha.ExecuteThermostatAction(ctx, authorize, cmd.deviceID, cmd.req)
}

func (*directBackend) OAuthHooks() (oauth.BrokerHooks, bool) { return oauth.BrokerHooks{}, false }

func (*directBackend) ActionBindings() (storage.Digest, map[string]storage.Digest) {
	return storage.Digest{}, nil
}

func (*directBackend) CheckActionMapping(storage.Request) error { return nil }

func (*directBackend) UsesBrokerMappings() bool { return false }

type brokerBackend struct {
	a      *adapter
	client *brokerclient.Client
}

func (b *brokerBackend) Run(ctx context.Context) error { return b.a.monitorBroker(ctx) }

func (b *brokerBackend) RestoreApprovals(approvals map[string]thermostat.Approval) error {
	if b.client != nil {
		b.client.RestoreApprovals(approvals)
	}
	return nil
}

func (b *brokerBackend) ThermostatApproval(deviceID string) (thermostat.Approval, bool) {
	if b.client == nil {
		return thermostat.Approval{}, false
	}
	return b.client.ThermostatApproval(deviceID)
}

func (b *brokerBackend) Confirmed() (storage.Digest, bool) { return b.a.brokerConfirmed() }

func (b *brokerBackend) CaptureQuery() func(id string) queryDevice {
	snap, _ := b.a.brokerSnapshot()
	return func(id string) queryDevice { return b.a.mapBrokerQueryDevice(id, snap) }
}

func (b *brokerBackend) PopulateHealth(h *report, obs *observation) {
	if obs != nil {
		snap, confirmed := b.a.brokerSnapshot()
		h.Snapshot = confirmed && snap != nil && snap.Ready && obs.generation != 0 && obs.generation == snap.Generation
		h.Sources = nil
	}
	h.Connected, h.Credential = b.client.StreamStatus()
	h.BrokerReloadFailed = b.a.brokerReloadFailed.Load()
	if h.Credential == "rejected" {
		h.Fault = "broker_unauthorized"
		h.Snapshot = false
	}
}

func (b *brokerBackend) ExecuteThermostatAction(ctx context.Context, id oauth.Identity, authorize homeassistant.Authorize, cmd *command) homeassistant.ActionResult {
	installFP, bindings := b.a.actionBindings()
	if installFP != cmd.installFP || bindings[cmd.deviceID] != cmd.mappingFP {
		return homeassistant.ActionResult{Outcome: homeassistant.OutcomeNotSent, Code: string(uncertain)}
	}
	return b.client.ExecuteThermostatAction(ctx, id, authorize, cmd.deviceID, cmd.installFP, cmd.mappingFP, cmd.req)
}

func (b *brokerBackend) OAuthHooks() (oauth.BrokerHooks, bool) {
	return oauth.BrokerHooks{
		Confirm:  b.a.brokerConfirmed,
		OnCancel: b.client.CancelActions,
		OnDrain:  b.client.DrainActions,
		OnWarn:   b.a.logDrainWarning,
	}, true
}

func (b *brokerBackend) ActionBindings() (storage.Digest, map[string]storage.Digest) {
	return b.a.actionBindings()
}

func (b *brokerBackend) CheckActionMapping(req storage.Request) error {
	return b.a.checkActionMapping(req)
}

func (*brokerBackend) UsesBrokerMappings() bool { return true }
