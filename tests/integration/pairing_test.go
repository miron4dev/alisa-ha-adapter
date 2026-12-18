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
