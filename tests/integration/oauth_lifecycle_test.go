package integration

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"time"
)

func (p *project) awaitUnlinked(ctx context.Context, within time.Duration) error {
	p.stage = "health-idle-expiry"
	ctx, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	for ctx.Err() == nil {
		out, err := docker(ctx, 5*time.Second, nil, nil, "exec", p.id, binaryPath, "health")
		if ctx.Err() != nil {
			break
		}
		var exit *exec.ExitError
		if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 1) {
			return err
		}
		var h health
		if out != "" {
			if json.Unmarshal([]byte(out), &h) != nil || !h.Live || h.Ready != (err == nil) ||
				h.Backlog != 0 || h.Notify != "unknown" || h.Expiry.IsZero() ||
				h.Ready != (h.Connected && h.Snapshot && h.Fault == "") ||
				!h.Snapshot && len(h.Sources) != 0 ||
				h.Ready && (h.LastSuccess == nil || h.Credential != "accepted" || len(h.Sources) == 0) {
				return errMismatch
			}
			if h.Ready && !h.Linked {
				p.linked = false
				return nil
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	return ctx.Err()
}

// B09 replay retention: access expiry vs refresh, post-restart replay,
// 60-second code expiry vs consumed-code replay, 4,095/4,096 capacity boundaries,
// overdue/idle refresh expiry, and replacement/unlink family isolation.
func replay(ctx context.Context, p *project) error {
	if err := p.init(ctx); err != nil {
		return err
	}

	// Phase 1a: rotate refresh token, expire access token offline, confirm refresh
	// still succeeds, restart cleanly, and replay the first refresh token.
	if err := p.startReady(ctx); err != nil {
		return err
	}
	pin, err := p.runWithPIN(ctx, "replay-link-rotate")
	if err != nil {
		return err
	}
	p.linked = true
	if err := p.ready(ctx); err != nil {
		return err
	}
	logs, err := p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pin) != nil {
		return errMismatch
	}
	if err := p.runner(ctx, "end-adapter"); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "expire-access"); err != nil {
		return err
	}
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "replay-expired-access"); err != nil {
		return err
	}
	if err := p.finish(ctx, false); err != nil {
		return err
	}
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "replay-old-refresh"); err != nil {
		return err
	}
	p.linked = false
	if err := p.ready(ctx); err != nil {
		return err
	}

	// Phase 1b: clean restart preserving consumed-code digest, then unredeemed code
	// expiry after 60s without affecting active grant, followed by consumed code replay
	// past its 60-second lifetime.
	pin1, err := p.runWithPIN(ctx, "replay-link-b")
	if err != nil {
		return err
	}
	p.linked = true
	if err := p.ready(ctx); err != nil {
		return err
	}
	logs, err = p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pin1) != nil {
		return errMismatch
	}
	if err := p.runner(ctx, "end-adapter"); err != nil {
		return err
	}
	if err := p.startReady(ctx); err != nil {
		return err
	}
	pin2, err := p.runWithPIN(ctx, "replay-approve-unredeemed")
	if err != nil {
		return err
	}
	p.stage = "wait-code-expiry"
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(62 * time.Second):
	}
	if err := p.runner(ctx, "replay-after-code-expiry"); err != nil {
		return err
	}
	p.linked = false
	if err := p.ready(ctx); err != nil {
		return err
	}
	logs, err = p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pin2) != nil {
		return errMismatch
	}
	if err := p.runner(ctx, "end-adapter"); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "check-unlinked"); err != nil {
		return err
	}

	// Phase 2: 4,095 spent digests -> one valid rotation succeeds (4,096) ->
	// clean restart -> replay oldest spent digest revokes the family.
	if err := p.startReady(ctx); err != nil {
		return err
	}
	pin, err = p.runWithPIN(ctx, "replay-link-c")
	if err != nil {
		return err
	}
	p.linked = true
	if err := p.ready(ctx); err != nil {
		return err
	}
	logs, err = p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pin) != nil {
		return errMismatch
	}
	if err := p.runner(ctx, "end-adapter"); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "seed-spent-4095"); err != nil {
		return err
	}
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "replay-rotate-4095"); err != nil {
		return err
	}
	if err := p.finish(ctx, false); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "check-spent-4096"); err != nil {
		return err
	}
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "replay-oldest-4096"); err != nil {
		return err
	}
	p.linked = false
	if err := p.ready(ctx); err != nil {
		return err
	}
	if err := p.finish(ctx, false); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "check-unlinked"); err != nil {
		return err
	}

	// Phase 3: At 4,096 capacity -> unknown token does not revoke -> valid rotation
	// returns invalid_grant and durably revokes the family, requiring relink.
	if err := p.startReady(ctx); err != nil {
		return err
	}
	pin, err = p.runWithPIN(ctx, "replay-link-d")
	if err != nil {
		return err
	}
	p.linked = true
	if err := p.ready(ctx); err != nil {
		return err
	}
	logs, err = p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pin) != nil {
		return errMismatch
	}
	if err := p.runner(ctx, "end-adapter"); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "seed-spent-4096"); err != nil {
		return err
	}
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "replay-overflow-4096"); err != nil {
		return err
	}
	p.linked = false
	if err := p.ready(ctx); err != nil {
		return err
	}
	if err := p.finish(ctx, false); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "check-unlinked"); err != nil {
		return err
	}

	// Phase 4: Overdue refresh expiry on startup, idle refresh expiry while running,
	// unlink, and fresh-generation isolation from obsolete credentials.
	if err := p.startReady(ctx); err != nil {
		return err
	}
	pin, err = p.runWithPIN(ctx, "replay-link-e")
	if err != nil {
		return err
	}
	p.linked = true
	if err := p.ready(ctx); err != nil {
		return err
	}
	logs, err = p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pin) != nil {
		return errMismatch
	}
	if err := p.runner(ctx, "end-adapter"); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "expire-refresh"); err != nil {
		return err
	}
	p.linked = false
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "replay-check-e-expired"); err != nil {
		return err
	}
	pin, err = p.runWithPIN(ctx, "replay-link-f")
	if err != nil {
		return err
	}
	p.linked = true
	if err := p.ready(ctx); err != nil {
		return err
	}
	logs, err = p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pin) != nil {
		return errMismatch
	}
	if err := p.runner(ctx, "end-adapter"); err != nil {
		return err
	}
	if err := p.runner(ctx, "begin-adapter"); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "expire-soon"); err != nil {
		return err
	}
	if err := p.serve(ctx, "adapter"); err != nil {
		return err
	}
	// First confirm the grant starts live, then wait for the background expiry
	// loop in grants.Run() to revoke it durably without any incoming requests.
	if err := p.ready(ctx); err != nil {
		return err
	}
	if err := p.awaitUnlinked(ctx, 20*time.Second); err != nil {
		return err
	}
	if err := p.runner(ctx, "replay-check-f2-expired"); err != nil {
		return err
	}
	pin1, err = p.runWithPIN(ctx, "replay-link-g")
	if err != nil {
		return err
	}
	if err := p.ready(ctx); err != nil {
		return err
	}
	pin2, err = p.runWithPIN(ctx, "replay-link-h")
	if err != nil {
		return err
	}
	p.linked = true
	if err := p.ready(ctx); err != nil {
		return err
	}
	logs, err = p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pin1, pin2) != nil {
		return errMismatch
	}
	return p.runner(ctx, "end-adapter")
}

// B27 restore isolation: clean snapshots before unlink and before refresh rotation,
// state-only rollback rejected before network activity, simultaneous dual-store
// restore with interrupted offline recovery + retry, and fresh linking.
func restore(ctx context.Context, p *project) error {
	if err := p.init(ctx); err != nil {
		return err
	}

	// Branch 1: Snapshot before UNLINK (with pending work in state.json).
	if err := p.startReady(ctx); err != nil {
		return err
	}
	pin, err := p.runWithPIN(ctx, "restore-link1")
	if err != nil {
		return err
	}
	p.linked = true
	if err := p.ready(ctx); err != nil {
		return err
	}
	logs, err := p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pin) != nil {
		return errMismatch
	}
	if err := p.runner(ctx, "end-adapter"); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "seed-pending"); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "save-install-id"); err != nil {
		return err
	}
	// Clean restart preserves the current grant.
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "restore-check1"); err != nil {
		return err
	}
	if err := p.finish(ctx, false); err != nil {
		return err
	}
	if err := p.offline(ctx, nil, "cp /state/state.json /offline/unlink-state && cp /installation/installation.json /offline/unlink-inst"); err != nil {
		return err
	}
	// Unlink the live grant.
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "restore-unlink1"); err != nil {
		return err
	}
	p.linked = false
	if err := p.ready(ctx); err != nil {
		return err
	}
	if err := p.finish(ctx, false); err != nil {
		return err
	}
	// State-only rollback must fail closed before any network activity.
	if err := p.offline(ctx, nil, "cp /offline/unlink-state /state/state.json && chmod 0600 /state/state.json"); err != nil {
		return err
	}
	if err := p.rejected(ctx); err != nil {
		return err
	}
	// Simultaneous dual-store restore offline -> interrupt recovery -> verify
	// old pair stays rejected -> retry recovery -> verify clean reset & fresh link.
	if err := p.offline(ctx, nil, "cp /offline/unlink-state /state/state.json && cp /offline/unlink-inst /installation/installation.json && chmod 0600 /state/state.json /installation/installation.json && mkdir /state/.state.json.tmp"); err != nil {
		return err
	}
	if err := p.configCLI(ctx, "recover", "adapter", 1, "storage commit failed"); err != nil {
		return err
	}
	if err := p.offline(ctx, nil, "! test -e /installation/installation.json"); err != nil {
		return err
	}
	if err := p.rejected(ctx); err != nil {
		return err
	}
	if err := p.offline(ctx, nil, "rmdir /state/.state.json.tmp"); err != nil {
		return err
	}
	if err := p.rejected(ctx); err != nil {
		return err
	}
	if err := p.recover(ctx); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "check-new-install-id"); err != nil {
		return err
	}
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "restore-rejected1"); err != nil {
		return err
	}

	// Branch 2: Snapshot before REFRESH ROTATION (with pending work).
	pin, err = p.runWithPIN(ctx, "restore-link2")
	if err != nil {
		return err
	}
	p.linked = true
	if err := p.ready(ctx); err != nil {
		return err
	}
	logs, err = p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pin) != nil {
		return errMismatch
	}
	if err := p.runner(ctx, "end-adapter"); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "seed-pending"); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "save-install-id"); err != nil {
		return err
	}
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "restore-check2"); err != nil {
		return err
	}
	if err := p.finish(ctx, false); err != nil {
		return err
	}
	if err := p.offline(ctx, nil, "cp /state/state.json /offline/refresh-state && cp /installation/installation.json /offline/refresh-inst"); err != nil {
		return err
	}
	// Rotate refresh token.
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "restore-rotate2"); err != nil {
		return err
	}
	if err := p.finish(ctx, false); err != nil {
		return err
	}
	// State-only rollback must fail closed before network activity.
	if err := p.offline(ctx, nil, "cp /offline/refresh-state /state/state.json && chmod 0600 /state/state.json"); err != nil {
		return err
	}
	if err := p.rejected(ctx); err != nil {
		return err
	}
	// Simultaneous dual-store restore -> enforce offline recovery before startup ->
	// verify old access, refresh and code fail and fresh linking works.
	if err := p.offline(ctx, nil, "cp /offline/refresh-state /state/state.json && cp /offline/refresh-inst /installation/installation.json && chmod 0600 /state/state.json /installation/installation.json"); err != nil {
		return err
	}
	if err := p.recover(ctx); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "check-new-install-id"); err != nil {
		return err
	}
	p.linked = false
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "restore-rejected23"); err != nil {
		return err
	}
	pin, err = p.runWithPIN(ctx, "restore-link4")
	if err != nil {
		return err
	}
	p.linked = true
	if err := p.ready(ctx); err != nil {
		return err
	}
	logs, err = p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pin) != nil {
		return errMismatch
	}
	return p.runner(ctx, "end-adapter")
}

// B28 identity isolation: equivalent normalized origin + routine secret rotation
// preserve the link; mismatched records fail closed; changing installation ID,
// HA origin port, skill ID or OAuth client ID each revokes the link and pending
// work permanently without reviving on revert.
func identity(ctx context.Context, p *project) error {
	if err := p.init(ctx); err != nil {
		return err
	}
	if err := p.offline(ctx, nil,
		`sed 's|https://ha.test$|https://HA.TEST:443/|' /config/adapter.yaml > /config/equiv.yaml &&
		 sed 's|https://ha.test$|https://ha.test:444|' /config/adapter.yaml > /config/port.yaml &&
		 sed 's|skill_id: synthetic$|skill_id: synthetic-other|' /config/adapter.yaml > /config/skill.yaml &&
		 sed 's|oauth_client_id: integration$|oauth_client_id: integration-other|' /config/adapter.yaml > /config/client.yaml`); err != nil {
		return err
	}

	// Step 1: Link, then switch to an equivalent normalized origin and rotate
	// all three same-identity secrets. The link must survive intact.
	if err := p.startReady(ctx); err != nil {
		return err
	}
	pin, err := p.runWithPIN(ctx, "identity-link")
	if err != nil {
		return err
	}
	p.linked = true
	if err := p.ready(ctx); err != nil {
		return err
	}
	logs, err := p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pin) != nil {
		return errMismatch
	}
	if err := p.runner(ctx, "end-adapter"); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "rotate-secrets"); err != nil {
		return err
	}
	p.stage = "restart-simulator"
	if _, err := p.compose(ctx, 15*time.Second, nil, "restart", "simulator"); err != nil {
		return err
	}
	if err := p.runner(ctx, "wait-simulator"); err != nil {
		return err
	}
	if err := p.runner(ctx, "begin-adapter"); err != nil {
		return err
	}
	if err := p.serve(ctx, "equiv"); err != nil {
		return err
	}
	if err := p.ready(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "identity-check-rotated"); err != nil {
		return err
	}
	if err := p.finish(ctx, false); err != nil {
		return err
	}

	// Step 2: Mismatched installation ID fails closed before network activity;
	// matched new installation ID revokes the link & pending work and never revives on revert.
	if err := p.offlineStore(ctx, "seed-pending"); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "save-install-id"); err != nil {
		return err
	}
	if err := p.offline(ctx, nil, "cp /state/state.json /offline/id-state && cp /installation/installation.json /offline/id-inst"); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "mismatch-install-id"); err != nil {
		return err
	}
	if err := p.rejected(ctx); err != nil {
		return err
	}
	if err := p.offline(ctx, nil, "cp /offline/id-state /state/state.json && cp /offline/id-inst /installation/installation.json && chmod 0600 /state/state.json /installation/installation.json"); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "change-install-id"); err != nil {
		return err
	}
	p.linked = false
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "identity-check-revoked"); err != nil {
		return err
	}
	if err := p.finish(ctx, false); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "check-unlinked"); err != nil {
		return err
	}
	if err := p.offlineStore(ctx, "revert-install-id"); err != nil {
		return err
	}
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "identity-check-revoked"); err != nil {
		return err
	}

	// Step 3-5: Change HA origin port, skill ID, and OAuth client ID separately,
	// confirming each revokes the grant & pending work and never revives on revert.
	for _, tc := range []struct {
		cfg         string
		unreachable bool
		check       string
	}{
		{"port", true, "identity-check-revoked"},
		{"skill", false, "identity-check-revoked"},
		{"client", false, "identity-check-revoked-client"},
	} {
		pin, err = p.runWithPIN(ctx, "identity-link")
		if err != nil {
			return err
		}
		p.linked = true
		if err := p.ready(ctx); err != nil {
			return err
		}
		logs, err = p.stop(ctx, false)
		if err != nil || checkNoAuthLeaks(logs, pin) != nil {
			return errMismatch
		}
		if err := p.runner(ctx, "end-adapter"); err != nil {
			return err
		}
		if err := p.offlineStore(ctx, "seed-pending"); err != nil {
			return err
		}

		// Start with the changed identity.
		p.linked = false
		if tc.unreachable {
			if err := p.serve(ctx, tc.cfg); err != nil {
				return err
			}
			if err := p.await(ctx, tc.cfg, 15*time.Second, func(h health) bool { return !h.Connected && h.Fault == "ha_unavailable" && !h.Linked }); err != nil {
				return err
			}
			if err := p.runner(ctx, tc.check); err != nil {
				return err
			}
			if _, err := p.stop(ctx, false); err != nil {
				return err
			}
			if err := p.runner(ctx, "verify"); err != nil {
				return err
			}
		} else {
			if err := p.runner(ctx, "begin-adapter"); err != nil {
				return err
			}
			if err := p.serve(ctx, tc.cfg); err != nil {
				return err
			}
			if err := p.ready(ctx); err != nil {
				return err
			}
			if err := p.runner(ctx, tc.check); err != nil {
				return err
			}
			if err := p.finish(ctx, false); err != nil {
				return err
			}
		}
		if err := p.offlineStore(ctx, "check-unlinked"); err != nil {
			return err
		}

		// Revert to the original identity: old link and work must never revive.
		if err := p.startReady(ctx); err != nil {
			return err
		}
		if err := p.runner(ctx, "identity-check-revoked"); err != nil {
			return err
		}
	}

	// Final fresh link and rotation after reverting all identity changes.
	pin, err = p.runWithPIN(ctx, "identity-link-rotate")
	if err != nil {
		return err
	}
	p.linked = true
	if err := p.ready(ctx); err != nil {
		return err
	}
	logs, err = p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pin) != nil {
		return errMismatch
	}
	return p.runner(ctx, "end-adapter")
}
