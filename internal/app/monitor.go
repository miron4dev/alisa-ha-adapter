package app

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
)

type unitResult struct {
	generation int64
	unit       string
	fault      string
}

func (a *adapter) startUnitCheck(parent context.Context, workers *sync.WaitGroup, gen int64, results chan<- unitResult) context.CancelFunc {
	ctx, cancel := context.WithCancel(parent)
	workers.Go(func() { a.verifyUnit(ctx, gen, results) })
	return cancel
}

// Unit verification is scoped to one subscription. Keep the WebSocket reader
// moving during REST requests and retry temporary failures even on a quiet HA.
func (a *adapter) verifyUnit(ctx context.Context, gen int64, results chan<- unitResult) {
	for delay := time.Second; ctx.Err() == nil; delay = min(delay*2, 10*time.Second) {
		unit, err := a.ha.VerifySubscriptionUnit(ctx, gen)
		fault := faultCode(err)
		if err == nil && unit != device.Temperature.Unit().HA {
			fault = "incompatible_unit"
		}
		select {
		case results <- unitResult{gen, unit, fault}:
		case <-ctx.Done():
			return
		}
		if err == nil || errors.Is(err, homeassistant.ErrUnauthorized) || errors.Is(err, homeassistant.ErrForbidden) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

// monitor serializes availability transitions and commits narrowed approvals.
// Join both producers before taking the final copy of the approved ranges.
func (a *adapter) monitor(parent context.Context) error {
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	updates := make(chan homeassistant.StreamUpdate, 1)
	results := make(chan unitResult)
	workers.Go(func() {
		err := a.ha.RunStream(ctx, func(u homeassistant.StreamUpdate) {
			select {
			case updates <- u:
			case <-ctx.Done():
			}
		})
		// Explicit credential rejection has already been delivered as a
		// fault. Stay live for the operator without retrying the bad token.
		if !errors.Is(err, homeassistant.ErrUnauthorized) && ctx.Err() == nil {
			cancel()
		}
	})
	defer func() { cancel(); workers.Wait() }()
	needUnit := a.reg.NeedsTemperatureUnit()
	var snap homeassistant.Snapshot
	var unit unitResult
	var stopCheck context.CancelFunc
	for {
		select {
		case <-ctx.Done():
			workers.Wait()
			if parent.Err() == nil {
				return errStopped
			}
			// Persist final narrowed approvals under a bounded non-canceled context.
			finalCtx, finalCancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
			_, _, err := a.syncLimits(finalCtx)
			finalCancel()
			return err
		case update := <-updates:
			snap = update.Snapshot
			gen := snap.Generation()
			if gen != unit.generation {
				if stopCheck != nil {
					stopCheck()
				}
				unit = unitResult{generation: gen}
				if gen != 0 && needUnit {
					unit.fault = "unit_pending"
					stopCheck = a.startUnitCheck(ctx, &workers, gen, results)
				}
			}
			if update.Fault != nil {
				unit.fault = faultCode(update.Fault)
			}
		case verified := <-results:
			if verified.generation != snap.Generation() {
				continue
			}
			unit = verified
		}
		if err := a.persistLimits(ctx); err != nil {
			return err
		}
		a.publish(snap, unit)
	}
}

func (a *adapter) publish(snap homeassistant.Snapshot, unit unitResult) {
	next := &observation{generation: snap.Generation()}
	previous := a.status.Load()
	if previous == nil {
		previous = &observation{}
	}
	next.LastFault, next.LastSuccess = previous.LastFault, previous.LastSuccess
	next.Fault = unit.fault
	if unit.fault != "unit_pending" {
		if live := snap.Climate(unit.unit); live != nil {
			next.Sources = a.sources(live)
			for i, src := range next.Sources {
				if src.Fault != "" && next.Fault == "" {
					next.Fault = src.Fault
				}
				if i >= len(previous.Sources) || previous.Sources[i] != src {
					a.log.Info("source_status", "device", src.Device, "property", src.Property, "role", src.Role, "selected", src.Selected, "fault", src.Fault)
				}
			}
		}
	}
	if next.Fault == "" {
		now := time.Now().UTC()
		next.LastSuccess = &now
	} else if next.Fault != "unit_pending" {
		next.LastFault = next.Fault
	}
	if next.Fault != previous.Fault || next.generation != previous.generation {
		a.log.Info("ha_status", "snapshot_ready", next.generation != 0, "fault", next.Fault)
	}
	a.status.Store(next)
}
