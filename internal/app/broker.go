//go:build unix

package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/brokerclient"
	"github.com/miron4dev/alisa-ha-adapter/internal/brokerproto"
	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

const brokerCertReloadInterval = 5 * time.Second

// brokerBinding derives Adapter's installation binding in Broker mode per
// ADR-0007 §4: SHA-256(adapter_install_id || broker_origin || "\x00" ||
// installation_fp || "\x00" || skill_id || "\x00" || oauth_client_id).
func brokerBinding(c *config.Config, installID, brokerFP storage.Digest) storage.Digest {
	h := sha256.New()
	_, _ = h.Write(installID[:])
	_, _ = h.Write([]byte(c.Broker.URL))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(hex.EncodeToString(brokerFP[:])))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(c.Yandex.SkillID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(c.Yandex.OAuthClientID))
	return storage.Digest(h.Sum(nil))
}

type brokerRuntimeState struct {
	mu         sync.RWMutex
	confirmed  bool
	installFP  storage.Digest
	binding    storage.Digest
	mappingFPs map[string]storage.Digest
	latestSnap *brokerproto.SnapshotFrame
}

func newBrokerRuntimeState() *brokerRuntimeState {
	return &brokerRuntimeState{mappingFPs: make(map[string]storage.Digest)}
}

func (a *adapter) brokerConfirmed() (storage.Digest, bool) {
	if a.brokerState == nil {
		return a.identity, true
	}
	a.brokerState.mu.RLock()
	defer a.brokerState.mu.RUnlock()
	return a.brokerState.binding, a.brokerState.confirmed
}

// actionBindings returns one immutable generation for the entire request.
// Reconciliation replaces the map rather than modifying published entries.
func (a *adapter) actionBindings() (storage.Digest, map[string]storage.Digest) {
	if a.brokerState == nil {
		return storage.Digest{}, nil
	}
	a.brokerState.mu.RLock()
	defer a.brokerState.mu.RUnlock()
	if !a.brokerState.confirmed {
		return storage.Digest{}, nil
	}
	return a.brokerState.installFP, a.brokerState.mappingFPs
}

func (a *adapter) brokerSnapshot() (*brokerproto.SnapshotFrame, bool) {
	if a.brokerState == nil {
		return nil, false
	}
	a.brokerState.mu.RLock()
	defer a.brokerState.mu.RUnlock()
	if !a.brokerState.confirmed || a.brokerState.latestSnap == nil {
		return nil, false
	}
	return a.brokerState.latestSnap, true
}

func (a *adapter) logDrainWarning(reason string, rep oauth.DrainReport) {
	if a.log != nil {
		a.log.Warn("broker_action_drain_warning",
			"reason", reason,
			"handed_off_in_flight", rep.HandedOff,
			"uncertain_in_flight", rep.Uncertain,
			"action_ids", rep.ActionIDs,
		)
	}
}

func (a *adapter) monitorBroker(parent context.Context) error {
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	events := make(chan brokerclient.StreamEvent, 1)

	workers.Go(func() {
		err := a.broker.RunStream(ctx, func(ev brokerclient.StreamEvent) {
			select {
			case events <- ev:
			case <-ctx.Done():
			}
		})
		if ctx.Err() == nil && err != nil {
			cancel()
		}
	})
	workers.Go(func() {
		ticker := time.NewTicker(brokerCertReloadInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				failed := a.broker.ReloadTLS() != nil
				if a.brokerReloadFailed.Swap(failed) != failed && a.log != nil {
					a.log.Warn("broker_tls_reload", "failed", failed)
				}
			}
		}
	})
	defer func() { cancel(); workers.Wait() }()

	for {
		select {
		case <-ctx.Done():
			workers.Wait()
			if parent.Err() == nil {
				return errStopped
			}
			finalCtx, finalCancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
			_, _, err := a.syncLimits(finalCtx)
			finalCancel()
			return err
		case ev := <-events:
			if !ev.Confirmed || ev.Frame == nil {
				a.handleBrokerDisconnect(ev.Fault)
				continue
			}
			if err := a.reconcileBrokerSnapshot(ctx, ev.Frame); err != nil {
				return err
			}
		}
	}
}

func (a *adapter) handleBrokerDisconnect(fault string) {
	a.brokerState.mu.Lock()
	a.brokerState.confirmed = false
	a.brokerState.latestSnap = nil
	a.brokerState.mappingFPs = make(map[string]storage.Digest)
	a.brokerState.mu.Unlock()
	if a.grants != nil {
		a.grants.ClosePairing()
	}
	if fault == "" {
		fault = "broker_disconnected"
	}
	a.publishBrokerStatus(0, false, fault)
}

func (a *adapter) reconcileBrokerSnapshot(ctx context.Context, frame *brokerproto.SnapshotFrame) error {
	newFP := frame.InstallationFP
	newBind := brokerBinding(a.cfg, a.adapterInstallID, newFP)

	// 1. B28: Detect confirmed installation_fp change against durable storage.
	v, err := a.store.Read(ctx)
	if err != nil {
		return err
	}
	storedFP := v.Data.BrokerInstallationFP
	if storedFP != newFP {
		if storedFP != (storage.Digest{}) || v.Data.Grant != nil {
			// Revoke existing link (two-phase "revoking"), close pairing, cancel & drain in-flight Broker actions.
			if a.grants != nil {
				if _, err := a.grants.RevokeForBindingChange(ctx, newBind); err != nil {
					return err
				}
			} else if v.Data.Grant != nil {
				if err := a.store.Revoke(ctx, v.Data.Grant.Generation); err != nil {
					return err
				}
			}
			a.broker.ClearApprovals()
			a.savedMu.Lock()
			a.saved = make(map[string]thermostat.Approval)
			a.savedMu.Unlock()
		}
		// Commit new BrokerInstallationFP (and clear stale approvals on change) before serving requests.
		if err := a.store.Update(ctx, func(d *storage.Data) error {
			d.BrokerInstallationFP = newFP
			if storedFP != (storage.Digest{}) {
				d.Approvals = nil
			}
			return nil
		}); err != nil {
			return err
		}
		if a.log != nil && storedFP != (storage.Digest{}) {
			a.log.Warn("broker_installation_changed")
		}
	}

	// 2. Build confirmed mapping_fp map for configured logical devices.
	nextMappings := make(map[string]storage.Digest, len(a.reg.Devices()))
	for _, sd := range frame.Devices {
		d, err := a.reg.Lookup(sd.ID)
		if err != nil || d.Type() != sd.Type {
			continue
		}
		nextMappings[sd.ID] = sd.MappingFP
	}

	// Install the complete frame after B28 invalidation, including absent approvals.
	a.broker.ReplaceApprovals(frame)
	if err := a.persistLimits(ctx); err != nil {
		return err
	}

	// 3. B29: Discard cached/pending Requests & obsolete Notifications for changed
	// mappings BEFORE publishing confirmed=true so no caller observes a confirmed
	// state while stale B29 entries are still persisted.
	a.brokerState.mu.RLock()
	prevMappings := a.brokerState.mappingFPs
	wasConfirmed := a.brokerState.confirmed
	a.brokerState.mu.RUnlock()
	if !wasConfirmed || !maps.Equal(prevMappings, nextMappings) {
		if err := a.reconcileBrokerMappings(ctx, nextMappings); err != nil {
			return err
		}
	}

	// 4. Publish confirmed state & update OAuth binding.
	a.brokerState.mu.Lock()
	a.brokerState.installFP = newFP
	a.brokerState.binding = newBind
	a.brokerState.mappingFPs = nextMappings
	a.brokerState.latestSnap = frame
	a.brokerState.confirmed = true
	a.brokerState.mu.Unlock()
	if a.grants != nil {
		a.grants.SetBinding(newBind)
	}

	fault := frame.Fault
	if !frame.Ready && fault == "" {
		fault = "snapshot_pending"
	}
	a.publishBrokerStatus(frame.Generation, frame.Ready, fault)
	return nil
}

// reconcileBrokerMappings implements B29 in Broker mode: under the same
// installation_fp, any Request whose device mapping_fp changed is replaced with
// a Discarded marker for the remainder of its 10-minute window, and obsolete
// Notifications for changed devices are dropped while preserving sibling devices.
func (a *adapter) reconcileBrokerMappings(ctx context.Context, currentMappings map[string]storage.Digest) error {
	err := a.store.Update(ctx, func(d *storage.Data) error {
		now := time.Now()
		changed := false

		// Prune expired requests and discard any non-discarded request whose mapping changed.
		origReq := len(d.Requests)
		d.Requests = slices.DeleteFunc(d.Requests, func(r storage.Request) bool { return expired(r, now) })
		if len(d.Requests) != origReq {
			changed = true
		}
		for i, r := range d.Requests {
			if r.Discarded {
				continue
			}
			if len(r.Results) == 0 || r.Mapping != a.actionMappingWith(r.Results, currentMappings) {
				d.Requests[i] = storage.Request{ID: r.ID, Expires: r.Expires, ExpiresNanos: r.ExpiresNanos, Discarded: true}
				changed = true
			}
		}

		// Drop obsolete Notifications/Accepted projections for changed device mappings.
		obsolete := func(id string, mp storage.MappedProjection) bool {
			fp, ok := currentMappings[id]
			if !ok || fp == (storage.Digest{}) {
				return true
			}
			return mp.Mapping != hex.EncodeToString(fp[:])
		}
		if d.Grant != nil {
			beforeAcc := len(d.Notifications.Accepted)
			maps.DeleteFunc(d.Notifications.Accepted, obsolete)
			if len(d.Notifications.Accepted) != beforeAcc {
				changed = true
			}
			beforeQ := len(d.Notifications.Queue)
			d.Notifications.Queue = slices.DeleteFunc(d.Notifications.Queue, func(n storage.Notification) bool {
				return obsolete(n.Device, n.MappedProjection)
			})
			if len(d.Notifications.Queue) != beforeQ {
				changed = true
			}
		}
		if !changed {
			return errUnchangedActions
		}
		return nil
	})
	if errors.Is(err, errUnchangedActions) {
		return nil
	}
	return err
}

func (a *adapter) publishBrokerStatus(gen int64, ready bool, fault string) {
	next := &observation{generation: gen}
	previous := a.status.Load()
	if previous == nil {
		previous = &observation{}
	}
	next.LastFault, next.LastSuccess = previous.LastFault, previous.LastSuccess
	next.Fault = fault
	if ready && fault == "" {
		now := time.Now().UTC()
		next.LastSuccess = &now
	} else if fault != "" && fault != "unit_pending" {
		next.LastFault = fault
	}
	if a.log != nil && (next.Fault != previous.Fault || next.generation != previous.generation) {
		a.log.Info("broker_status", "snapshot_ready", gen != 0 && ready, "fault", next.Fault)
	}
	a.status.Store(next)
}

func (a *adapter) mapBrokerQueryDevice(id string, frame *brokerproto.SnapshotFrame) queryDevice {
	d, err := a.reg.Lookup(id)
	if err != nil {
		return queryDevice{ID: id, ErrorCode: "DEVICE_NOT_FOUND"}
	}
	if frame == nil || !frame.Ready {
		return queryDevice{ID: id, ErrorCode: "DEVICE_UNREACHABLE"}
	}
	var match *brokerproto.SnapshotDevice
	for i := range frame.Devices {
		if frame.Devices[i].ID == id {
			match = &frame.Devices[i]
			break
		}
	}
	if match == nil || match.Type != d.Type() {
		return queryDevice{ID: id, ErrorCode: "DEVICE_UNREACHABLE"}
	}
	switch d.Type() {
	case device.Thermostat:
		if match.Thermostat == nil {
			return queryDevice{ID: id, ErrorCode: "DEVICE_UNREACHABLE"}
		}
		if match.Thermostat.ErrorCode != "" {
			return queryDevice{ID: id, ErrorCode: match.Thermostat.ErrorCode}
		}
		if !match.Online || match.Thermostat.Target == nil {
			return queryDevice{ID: id, ErrorCode: "DEVICE_UNREACHABLE"}
		}
		return queryDevice{
			ID: id,
			Capabilities: []queryCapability{{
				Type: rangeCapability,
				State: rangeQueryState{
					Instance: device.Temperature,
					Value:    *match.Thermostat.Target,
				},
			}},
		}
	case device.ClimateSensor:
		if !match.Online {
			return queryDevice{ID: id, ErrorCode: "DEVICE_UNREACHABLE"}
		}
		wireProps, err := brokerproto.FromWireProperties(match.Properties)
		if err != nil {
			return queryDevice{ID: id, ErrorCode: "DEVICE_UNREACHABLE"}
		}
		byProp := make(map[device.Property]climate.Measurement, len(wireProps))
		for _, m := range wireProps {
			byProp[m.Property] = m
		}
		var filtered []climate.Measurement
		for _, r := range d.Readings() {
			if m, ok := byProp[r.Property]; ok {
				filtered = append(filtered, m)
			}
		}
		if len(filtered) == 0 {
			return queryDevice{ID: id, ErrorCode: "DEVICE_UNREACHABLE"}
		}
		return queryDevice{ID: id, Properties: filtered}
	}
	return queryDevice{ID: id, ErrorCode: "DEVICE_UNREACHABLE"}
}
