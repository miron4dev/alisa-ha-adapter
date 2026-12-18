package integration

import (
	"context"
	"strings"
	"time"
)

func (p *project) household(ctx context.Context) error {
	files, err := examples()
	if err != nil {
		return err
	}
	if err := p.install(ctx, files); err != nil {
		return err
	}
	return p.init(ctx)
}

func (p *project) offlineHA(ctx context.Context, fault string) error {
	return p.await(ctx, fault, 20*time.Second, func(h health) bool {
		return !h.Connected && !h.Snapshot && h.Fault == fault
	})
}

func subscription(ctx context.Context, p *project) error {
	if err := p.household(ctx); err != nil {
		return err
	}
	for _, name := range []string{"auth", "upgrade", "rest"} {
		if err := p.runner(ctx, "script-"+name); err != nil {
			return err
		}
		if err := p.serve(ctx, "household"); err != nil {
			return err
		}
		if err := p.await(ctx, name, 10*time.Second, func(h health) bool { return h.Credential == "rejected" && !h.Snapshot && h.Fault == "ha_unauthorized" }); err != nil {
			return err
		}
		until := time.Now().Add(1500 * time.Millisecond)
		// Keep the process alive past the first retry window. Authentication
		// rejection is terminal and must produce exactly one upgrade.
		if err := p.runner(ctx, "public-original"); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Until(until)):
		}
		if _, err := p.stop(ctx, false); err != nil {
			return err
		}
		if err := p.runner(ctx, "audit-"+name); err != nil {
			return err
		}
	}
	if err := p.runner(ctx, "script-setup"); err != nil {
		return err
	}
	if err := p.serve(ctx, "household"); err != nil {
		return err
	}
	for _, fault := range []string{"ha_unavailable", "ha_subscription", "ha_timeout", "ha_invalid_response", "ha_timeout", "ha_invalid_response"} {
		if err := p.await(ctx, fault, 20*time.Second, func(h health) bool {
			return h.LastSuccess == nil && !h.Snapshot && h.Fault == fault
		}); err != nil {
			return err
		}
	}
	if err := p.ready(ctx); err != nil {
		return err
	}
	const climate = "climate.living_room"
	const primary = "sensor.tado_humidity"
	for _, tc := range []struct {
		name  string
		match func(health) bool
	}{
		{"unrelated", func(h health) bool { return h.Ready && len(h.Sources) == 6 }},
		{"delete", func(h health) bool {
			return h.Fault == "missing_value" && h.has(climate, "target", "", true) && h.has(climate, "primary", "missing_value", false) && h.has("sensor.switchbot_temperature", "fallback", "", true)
		}},
		{"restore", func(h health) bool { return h.Ready && h.has(climate, "primary", "", true) }},
		{"remove", func(h health) bool {
			return h.Fault == "missing_entity" && h.has(primary, "primary", "missing_entity", false) && h.has("sensor.switchbot_humidity", "fallback", "", true)
		}},
		{"add", func(h health) bool { return h.Ready && h.has(primary, "primary", "", true) }},
		{"malformed", func(h health) bool { return !h.Snapshot && h.Fault == "ha_invalid_response" }},
	} {
		if err := p.runner(ctx, "push-"+tc.name); err != nil {
			return err
		}
		if err := p.await(ctx, tc.name, 5*time.Second, tc.match); err != nil {
			return err
		}
	}
	if err := p.ready(ctx); err != nil {
		return err
	}
	logs, err := p.stop(ctx, false)
	if err != nil {
		return err
	}
	// No publication (even a transient one) before a complete subscription.
	before, _, ok := strings.Cut(logs, `"snapshot_ready":true`)
	if !ok || strings.Count(before, `"msg":"ha_status","snapshot_ready":false,"fault":"ha_invalid_response"`) != 2 {
		return errMismatch
	}
	return p.runner(ctx, "audit-setup")
}

func recovery(ctx context.Context, p *project) error {
	if err := p.household(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "script-loss"); err != nil {
		return err
	}
	if err := p.serve(ctx, "household"); err != nil {
		return err
	}
	if err := p.ready(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "push-interrupt"); err != nil {
		return err
	}
	if err := p.offlineHA(ctx, "ha_unavailable"); err != nil {
		return err
	}
	if err := p.ready(ctx); err != nil {
		return err
	}
	if err := p.offlineHA(ctx, "ha_heartbeat"); err != nil {
		return err
	}
	if err := p.ready(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "audit-loss"); err != nil {
		return err
	}
	p.stage = "ha-stop"
	if _, err := p.compose(ctx, 15*time.Second, nil, "stop", "simulator"); err != nil {
		return err
	}
	if err := p.offlineHA(ctx, "ha_unavailable"); err != nil {
		return err
	}
	if err := p.runner(ctx, "public-original"); err != nil {
		return err
	}
	if err := p.offline(ctx, nil, "touch /control/restarted"); err != nil {
		return err
	}
	// Count the entire simulator start against the recovery budget. The
	// adapter container ID and the health CLI target never change.
	p.stage = "ha-start"
	start := time.Now()
	deadline, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, err := p.compose(deadline, 15*time.Second, nil, "start", "simulator"); err != nil {
		return err
	}
	if err := p.await(deadline, "replacement", 30*time.Second, func(h health) bool {
		return h.Connected && h.Snapshot && h.Fault == "unavailable" && h.has("sensor.tado_humidity", "primary", "unavailable", false) && h.has("sensor.switchbot_humidity", "fallback", "", true)
	}); err != nil {
		return err
	}
	if err := p.runner(deadline, "push-add"); err != nil {
		return err
	}
	if err := p.await(deadline, "recovered", 30*time.Second, func(h health) bool {
		return h.Ready && h.LastFault == "unavailable" && h.has("sensor.tado_humidity", "primary", "", true)
	}); err != nil {
		return err
	}
	p.recovery = time.Since(start)
	if p.recovery > 30*time.Second {
		return errMismatch
	}
	if _, err := p.stop(ctx, false); err != nil {
		return err
	}
	return p.runner(ctx, "audit-restart")
}
