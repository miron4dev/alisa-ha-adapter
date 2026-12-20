package integration

import (
	"context"
	"errors"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Send the synthetic challenge over stdin only. The runner captures the 303
// locally and returns a fixed exit status without exposing the redirect.
func pairing(ctx context.Context, p *project) error {
	challenge := regexp.MustCompile(`^[0-9]{8}\n$`)
	if err := p.init(ctx); err != nil {
		return err
	}
	for _, steps := range [][]string{{"fill", "restart"}, {"failures", "approve"}} {
		if err := p.startReady(ctx); err != nil {
			return err
		}
		// An ordinary pipe must fail before opening a window. Verify closure
		// through the public endpoint independently of the CLI exit status.
		p.stage = "redirected-link"
		out, err := docker(ctx, 5*time.Second, nil, nil, "exec", p.id, binaryPath, "link")
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || out != "" {
			return errMismatch
		}
		if err := p.runner(ctx, "pairing-closed"); err != nil {
			return err
		}
		var pins []string
		for _, step := range steps {
			p.stage = "link"
			pin, err := docker(ctx, 5*time.Second, nil, nil, "exec", "-t", p.id, binaryPath, "link")
			pin = strings.ReplaceAll(pin, "\r\n", "\n")
			if err != nil || !challenge.MatchString(pin) {
				return errMismatch
			}
			pins = append(pins, strings.TrimSpace(pin))
			p.stage = "pairing-" + step
			if _, err := p.compose(ctx, 30*time.Second, []byte(pin), "run", "--rm", "-T", "--no-deps", "runner", p.stage); err != nil {
				return err
			}
			if err := p.ready(ctx); err != nil {
				return err
			}
		}
		logs, err := p.stop(ctx, false)
		if err != nil {
			return err
		}
		for _, pin := range pins {
			if strings.Contains(logs, pin) || strings.Contains(logs, "__Host-alisa-pairing") || strings.Contains(logs, "redirect_uri") {
				return errMismatch
			}
		}
		if err := p.runner(ctx, "end-adapter"); err != nil {
			return err
		}
	}
	return nil
}

// Keep synthetic credentials inside a disposable runner-only volume across
// clean adapter recreation. The host sees only the private pairing PIN.
func tokens(ctx context.Context, p *project) error {
	if err := p.init(ctx); err != nil {
		return err
	}
	if err := p.startReady(ctx); err != nil {
		return err
	}
	for _, step := range []string{"form", "basic"} {
		if err := p.issue(ctx, step); err != nil {
			return err
		}
		p.linked = true
		if err := p.ready(ctx); err != nil {
			return err
		}
	}
	if err := p.finish(ctx, false); err != nil {
		return err
	}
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
	if err := p.finish(ctx, false); err != nil {
		return err
	}
	return p.offlineRevocation(ctx)
}

func (p *project) issue(ctx context.Context, step string) error {
	p.stage = "tokens-" + step
	pin, err := docker(ctx, 5*time.Second, nil, nil, "exec", "-t", p.id, binaryPath, "link")
	pin = strings.ReplaceAll(pin, "\r\n", "\n")
	if err != nil || !regexp.MustCompile(`^[0-9]{8}\n$`).MatchString(pin) {
		return errMismatch
	}
	if _, err := p.compose(ctx, 30*time.Second, []byte(pin), "run", "--rm", "-T", "--no-deps", "runner", p.stage); err != nil {
		return err
	}
	return nil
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
		if err := p.issue(ctx, op); err != nil {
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
		if _, err := p.stop(ctx, false); err != nil {
			return err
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
