package integration

import (
	"context"
	"strings"
	"time"
)

func discoveryConfigs() (map[string]string, error) {
	files, err := examples()
	if err != nil {
		return nil, err
	}
	for name, body := range files {
		body = strings.Replace(body, "skill_id: example-skill", "skill_id: synthetic", 1)
		body = strings.Replace(body, "oauth_client_id: alisa-ha-adapter", "oauth_client_id: integration", 1)
		files[name] = body
	}
	// Edited household: rename living-heat and remove living-air (same installation & link).
	head, _, _ := strings.Cut(files["household"], "  - id: living-air")
	files["household-edited"] = strings.Replace(head, "name: Heating", "name: Radiator", 1)

	// Solo room sensor from studio (no thermostat, no CO2).
	prefix, rest, _ := strings.Cut(files["studio"], "devices:\n")
	_, sensorBody, _ := strings.Cut(rest, "  - id: studio-air")
	files["studio-solo"] = prefix + "devices:\n  - id: studio-air" + sensorBody
	return files, nil
}

// Exercises MIR-44 externally against the production container image:
// authenticated discovery & ordered queries for household, studio, and solo
// sensor configs, independent fallback failover & boundary rounding, 5000-byte
// response boundary, unvalidated 500 vs outage persistence, monotonic range
// narrowing across restart, and approved config edits with link preservation.
func discovery(ctx context.Context, p *project) error {
	files, err := discoveryConfigs()
	if err != nil {
		return err
	}
	if err := p.install(ctx, files); err != nil {
		return err
	}
	if err := p.init(ctx); err != nil {
		return err
	}

	// Phase 1: Start with HA unavailable (no validated range yet), link, verify
	// denied requests leave HA REST journal empty, discovery returns 500, and query
	// returns DEVICE_UNREACHABLE / DEVICE_NOT_FOUND.
	if err := p.serve(ctx, "household"); err != nil {
		return err
	}
	if err := p.await(ctx, "ha-unscripted", 15*time.Second, func(h health) bool { return !h.Snapshot && !h.Ready }); err != nil {
		return err
	}
	pin, err := p.runWithPIN(ctx, "discovery-pre-ha")
	if err != nil {
		return err
	}
	p.linked = true
	logs, err := p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pin) != nil || !strings.Contains(logs, `"msg":"discovery_unavailable"`) {
		return errMismatch
	}
	if err := p.runner(ctx, "discovery-end-outage"); err != nil {
		return err
	}

	// Phase 2: Household fixture live — exact discovery, mixed ordered query,
	// independent fallback failover, boundary rounding, narrowing 17..23, and 5000B limit.
	if err := p.runner(ctx, "discovery-begin-household"); err != nil {
		return err
	}
	if err := p.serve(ctx, "household"); err != nil {
		return err
	}
	if err := p.ready(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "discovery-household"); err != nil {
		return err
	}
	if _, err := p.stop(ctx, false); err != nil {
		return err
	}
	if err := p.runner(ctx, "discovery-end-household"); err != nil {
		return err
	}

	// Phase 3: Clean restart during HA outage — persisted narrowed descriptor still serves 200,
	// while queries return DEVICE_UNREACHABLE (never stale snapshot).
	if err := p.serve(ctx, "household"); err != nil {
		return err
	}
	if err := p.await(ctx, "outage", 15*time.Second, func(h health) bool { return !h.Snapshot && h.Linked }); err != nil {
		return err
	}
	if err := p.runner(ctx, "discovery-outage"); err != nil {
		return err
	}
	if _, err := p.stop(ctx, false); err != nil {
		return err
	}
	if err := p.runner(ctx, "discovery-end-outage"); err != nil {
		return err
	}

	// Phase 4: Clean restart with wide HA (5..25) — link survives, range stays 17..23, no spurious discovery_changed.
	if err := p.runner(ctx, "discovery-begin-household"); err != nil {
		return err
	}
	if err := p.serve(ctx, "household"); err != nil {
		return err
	}
	if err := p.ready(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "discovery-post-restart"); err != nil {
		return err
	}
	logs, err = p.stop(ctx, false)
	if err != nil || strings.Contains(logs, `"msg":"discovery_changed"`) {
		return errMismatch
	}
	if err := p.runner(ctx, "discovery-end-household"); err != nil {
		return err
	}

	// Phase 5: Approved same-installation edit (rename + remove living-air) — link survives,
	// signals discovery_changed, removed ID immediately returns DEVICE_NOT_FOUND, discovery reflects Radiator and 17..23.
	if err := p.runner(ctx, "discovery-begin-edited"); err != nil {
		return err
	}
	if err := p.serve(ctx, "household-edited"); err != nil {
		return err
	}
	if err := p.ready(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "discovery-edited"); err != nil {
		return err
	}
	logs, err = p.stop(ctx, false)
	if err != nil || !strings.Contains(logs, `"msg":"discovery_changed"`) {
		return errMismatch
	}
	if err := p.runner(ctx, "discovery-end-edited"); err != nil {
		return err
	}

	// Phase 6: Independent studio fixture (different IDs, room, no CO2, step 0.5).
	if err := p.runner(ctx, "discovery-begin-studio"); err != nil {
		return err
	}
	if err := p.serve(ctx, "studio"); err != nil {
		return err
	}
	if err := p.ready(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "discovery-studio"); err != nil {
		return err
	}
	if _, err := p.stop(ctx, false); err != nil {
		return err
	}
	if err := p.runner(ctx, "discovery-end-studio"); err != nil {
		return err
	}

	// Phase 7: Solo room climate sensor (no thermostats, zero /api/config REST reads).
	if err := p.runner(ctx, "discovery-begin-solo"); err != nil {
		return err
	}
	if err := p.serve(ctx, "studio-solo"); err != nil {
		return err
	}
	if err := p.ready(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "discovery-solo"); err != nil {
		return err
	}
	if _, err := p.stop(ctx, false); err != nil {
		return err
	}
	return p.runner(ctx, "discovery-end-solo")
}
