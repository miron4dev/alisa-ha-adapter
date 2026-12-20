package integration

import (
	"context"
	"errors"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var challengePattern = regexp.MustCompile(`^[0-9]{8}\n$`)

func checkNoAuthLeaks(logs string, pins ...string) error {
	for _, pin := range pins {
		if pin != "" && strings.Contains(logs, pin) {
			return errMismatch
		}
	}
	return nil
}

func (p *project) openLink(ctx context.Context) (string, error) {
	p.stage = "link"
	pin, err := docker(ctx, 5*time.Second, nil, nil, "exec", "-t", p.id, binaryPath, "link")
	pin = strings.ReplaceAll(pin, "\r\n", "\n")
	if err != nil || !challengePattern.MatchString(pin) {
		return "", errMismatch
	}
	return pin, nil
}

func (p *project) linkWithoutTTY(ctx context.Context) error {
	p.stage = "redirected-link"
	out, err := docker(ctx, 5*time.Second, nil, nil, "exec", p.id, binaryPath, "link")
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || out != "" {
		return errMismatch
	}
	return nil
}

func (p *project) runWithPIN(ctx context.Context, action string) (string, error) {
	pin, err := p.openLink(ctx)
	if err != nil {
		return "", err
	}
	p.stage = action
	if _, err := p.compose(ctx, 30*time.Second, []byte(pin), "run", "--rm", "-T", "--no-deps", "runner", action); err != nil {
		return "", err
	}
	return strings.TrimSpace(pin), nil
}

// Send the synthetic challenge over stdin only. The runner captures the 303
// locally and returns a fixed exit status without exposing the redirect.
func pairing(ctx context.Context, p *project) error {
	if err := p.init(ctx); err != nil {
		return err
	}

	// Run 1: closed window, redirected link while closed & while open, capacity,
	// window replacement, and discarding an unredeemed authorization code.
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.linkWithoutTTY(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "pairing-closed"); err != nil {
		return err
	}
	var pins []string
	pin1, err := p.runWithPIN(ctx, "pairing-fill")
	if err != nil {
		return err
	}
	pins = append(pins, pin1)
	pin2, err := p.runWithPIN(ctx, "pairing-replace-open")
	if err != nil {
		return err
	}
	pins = append(pins, pin2)
	// Redirected stdout while window 2 and its browser form are open must
	// receive no PIN and leave the window, form, and PIN completely unchanged.
	if err := p.linkWithoutTTY(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "pairing-replace-approve"); err != nil {
		return err
	}
	// Opening window 3 must discard the unredeemed authorization code from window 2.
	pin3, err := p.openLink(ctx)
	if err != nil {
		return err
	}
	pins = append(pins, strings.TrimSpace(pin3))
	if err := p.runner(ctx, "pairing-discarded-code"); err != nil {
		return err
	}
	if err := p.ready(ctx); err != nil {
		return err
	}
	logs, err := p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pins...) != nil {
		return errMismatch
	}
	if err := p.runner(ctx, "end-adapter"); err != nil {
		return err
	}

	// Run 2: B08/B31 invalid GET queries, 405 headers, and live form across restart.
	if err := p.startReady(ctx); err != nil {
		return err
	}
	pin, err := p.runWithPIN(ctx, "pairing-invalid-get")
	if err != nil {
		return err
	}
	logs, err = p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pin) != nil {
		return errMismatch
	}
	if err := p.runner(ctx, "end-adapter"); err != nil {
		return err
	}

	// Run 3: post-restart closed window & old form rejection, invalid CSRF/cookie
	// isolation, and five wrong PIN attempts closing the window.
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "pairing-post-restart"); err != nil {
		return err
	}
	pin, err = p.runWithPIN(ctx, "pairing-failures")
	if err != nil {
		return err
	}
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

	// Run 4: B31 POST rejections, concurrent approval, empty/absent state round-trips,
	// and leaving an unredeemed code across restart.
	if err := p.startReady(ctx); err != nil {
		return err
	}
	pins = nil
	for _, step := range []string{"pairing-approve", "pairing-state-empty", "pairing-state-absent"} {
		pin, err = p.runWithPIN(ctx, step)
		if err != nil {
			return err
		}
		pins = append(pins, pin)
		if err := p.ready(ctx); err != nil {
			return err
		}
	}
	logs, err = p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pins...) != nil {
		return errMismatch
	}
	if err := p.runner(ctx, "end-adapter"); err != nil {
		return err
	}

	// Run 5: unredeemed authorization code does not survive clean restart.
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "pairing-pending-lost"); err != nil {
		return err
	}
	return p.finish(ctx, false)
}

// Keep synthetic credentials inside a disposable runner-only volume across
// clean adapter recreation. The host sees only the private pairing PIN.
func tokens(ctx context.Context, p *project) error {
	if err := p.init(ctx); err != nil {
		return err
	}

	// Run 1: B07 Form and Basic client auth without PKCE + B09/B31 validation errors.
	if err := p.startReady(ctx); err != nil {
		return err
	}
	var pins []string
	for _, step := range []string{"form-plain", "basic-plain"} {
		pin, err := p.runWithPIN(ctx, "tokens-"+step)
		if err != nil {
			return err
		}
		pins = append(pins, pin)
		p.linked = true
		if err := p.ready(ctx); err != nil {
			return err
		}
	}
	logs, err := p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pins...) != nil {
		return errMismatch
	}
	if err := p.runner(ctx, "end-adapter"); err != nil {
		return err
	}

	// Run 2: B07 Form and Basic client auth with S256 PKCE + PKCE/refresh validation errors + rotation.
	if err := p.startReady(ctx); err != nil {
		return err
	}
	pins = nil
	for _, step := range []string{"form-pkce", "basic-pkce"} {
		pin, err := p.runWithPIN(ctx, "tokens-"+step)
		if err != nil {
			return err
		}
		pins = append(pins, pin)
		if err := p.ready(ctx); err != nil {
			return err
		}
	}
	logs, err = p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pins...) != nil {
		return errMismatch
	}
	if err := p.runner(ctx, "end-adapter"); err != nil {
		return err
	}

	// Run 3: Renewed credentials survive clean container recreation; obsolete refresh
	// leaves current link intact; concurrent refresh and concurrent code exchange each
	// allow at most one winner and revoke the affected family.
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.runner(ctx, "tokens-restart"); err != nil {
		return err
	}
	p.linked = false
	if err := p.ready(ctx); err != nil {
		return err
	}
	pin, err := p.runWithPIN(ctx, "tokens-race-code")
	if err != nil {
		return err
	}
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
	return p.offlineRevocation(ctx)
}

// The HA simulator listens only on 443. Preserve this unreachable origin
// across both revocations and recreations so identity changes cannot mask a failure.
func (p *project) offlineRevocation(ctx context.Context) error {
	if err := p.offline(ctx, nil, `sed 's/ha.test$/ha.test:444/' /config/adapter.yaml > /config/down.yaml`); err != nil {
		return err
	}
	down := func() error {
		return p.await(ctx, "ha-down", 15*time.Second, func(h health) bool { return !h.Connected && h.Fault == "ha_unavailable" })
	}
	if err := p.serve(ctx, "down"); err != nil {
		return err
	}
	if err := down(); err != nil {
		return err
	}
	for _, op := range []string{"unlink", "local"} {
		pin, err := p.runWithPIN(ctx, "tokens-"+op)
		if err != nil {
			return err
		}
		p.linked = true
		if err := down(); err != nil {
			return err
		}
		if op == "unlink" {
			if err := p.runner(ctx, "tokens-disconnect"); err != nil {
				return err
			}
		} else {
			p.stage = "revoke"
			for range 2 {
				if out, err := docker(ctx, 5*time.Second, nil, nil, "exec", p.id, binaryPath, "revoke"); err != nil || out != "" {
					return errMismatch
				}
			}
		}
		p.linked = false
		if err := down(); err != nil {
			return err
		}
		logs, err := p.stop(ctx, false)
		if err != nil || checkNoAuthLeaks(logs, pin) != nil {
			return errMismatch
		}
		if err := p.serve(ctx, "down"); err != nil {
			return err
		}
		if err := down(); err != nil {
			return err
		}
		if err := p.runner(ctx, "tokens-revoked"); err != nil {
			return err
		}
	}
	_, err := p.stop(ctx, false)
	return err
}
