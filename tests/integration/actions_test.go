package integration

import (
	"bufio"
	"context"
	"os/exec"
	"strings"
	"time"
)

// Reuse the production mounts and grant across clean restarts. Only the
// external runner holds the synthetic bearer or inspects HA traffic.
func actions(ctx context.Context, p *project) error {
	files, err := discoveryConfigs()
	if err != nil {
		return err
	}
	files["actions"] = files["household"] + "  - {id: study, type: thermostat, name: Heating, room: Study, entity: climate.zone_7, min: 16, max: 24, step: 0.5}\n"
	for _, bound := range []string{"min: 16", "max: 24"} {
		files[bound[:3]] = strings.Replace(files["household"], bound, "", 1)
	}
	if err := p.install(ctx, files); err != nil {
		return err
	}
	if err := p.init(ctx); err != nil {
		return err
	}
	for _, name := range []string{"min", "max"} {
		if err := p.configCLI(ctx, "check", name, 1, name+" is required"); err != nil {
			return err
		}
	}
	if err := p.runner(ctx, "silent"); err != nil {
		return err
	}
	for _, steps := range [][]string{
		{"link", "preflight", "grid", "mixed", "limits", "parallel"},
		{"restart", "serial"},
		{"interrupt"},
		{"replay", "readback", "late", "faults"},
	} {
		if err := p.runner(ctx, "actions-begin"); err != nil {
			return err
		}
		if err := p.serve(ctx, "actions"); err != nil {
			return err
		}
		if err := p.ready(ctx); err != nil {
			return err
		}
		var pin string
		for _, step := range steps {
			switch step {
			case "link":
				pin, err = p.runWithPIN(ctx, "actions-link")
				p.linked = true
			case "interrupt":
				err = p.interruptAction(ctx)
			default:
				err = p.runner(ctx, "actions-"+step)
			}
			if err != nil {
				return err
			}
		}
		if steps[0] != "interrupt" {
			logs, err := p.stop(ctx, false)
			if err != nil || checkNoAuthLeaks(logs, pin) != nil {
				return errMismatch
			}
		}
		if err := p.runner(ctx, "actions-end"); err != nil {
			return err
		}
	}
	return nil
}

// Stop only after WireMock observed the service POST and a mismatched
// readback. The runner emits one fixed signal and checks the interrupted reply.
func (p *project) interruptAction(ctx context.Context) error {
	p.stage = "actions-interrupt"
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "compose", "--env-file", "/dev/null", "-p", p.name, "-f", "../../compose.yaml", "-f", "compose.yaml", "run", "--rm", "-T", "--no-deps", "runner", "actions-interrupt")
	cmd.Env = p.env
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	scan := bufio.NewScanner(out)
	if !scan.Scan() || scan.Text() != "awaiting confirmation" {
		cancel()
		_ = cmd.Wait()
		return errMismatch
	}
	logs, stopErr := p.stop(ctx, false)
	if err := cmd.Wait(); err != nil {
		return err
	}
	if stopErr != nil {
		return stopErr
	}
	return checkNoAuthLeaks(logs, "")
}
