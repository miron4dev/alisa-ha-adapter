package integration

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"time"
)

const configDir = "/etc/alisa-ha-adapter/"
const binaryPath = "/usr/local/bin/alisa-ha-adapter"

var errMismatch = errors.New("unexpected adapter behavior")

// Every generated credential and every injected secret includes the canary.
// Check both output streams before forwarding even a successful CLI result.
func safeOutput(s string) bool {
	return !strings.Contains(s, "mir38-") && !strings.Contains(s, "PRIVATE KEY-----")
}

func (p *project) configCLI(ctx context.Context, name, file string, code int, want ...string) error {
	var input []byte
	if name == "recover" {
		input = []byte("RECOVER\n")
	}
	err := p.command(ctx, input, code, want, name, "--config", configDir+file+".yaml")
	p.stage = "cli-" + name + "-" + file
	return err
}

func (p *project) init(ctx context.Context) error {
	return p.configCLI(ctx, "init", "adapter", 0, "Initialized unlinked storage.")
}

// Only this networkless helper may change the disposable mounts.
func (p *project) offline(ctx context.Context, input []byte, script string) error {
	p.stage = "offline"
	_, err := p.compose(ctx, 20*time.Second, input, "run", "--rm", "-T", "--no-deps", "--user", "10001:10001", "fixtures", "sh", "-ec", script)
	return err
}

func (p *project) offlineStore(ctx context.Context, action string) error {
	p.stage = "store-" + action
	_, err := p.compose(ctx, 20*time.Second, nil, "run", "--rm", "-T", "--no-deps", "--user", "10001:10001", "fixtures", "/tools/runner", "store-"+action)
	if err != nil {
		reason := failureReason(err)
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			switch exit.ExitCode() {
			case 15:
				reason = "assertion"
			case 20:
				reason = "read-pair"
			case 21:
				reason = "missing-grant"
			case 22:
				reason = "write-pair"
			}
		}
		p.stage += "-" + reason
	}
	return err
}

// The same helper runs before several distinct identity and restore changes.
func (p *project) seedPending(ctx context.Context, phase string) error {
	err := p.offlineStore(ctx, "seed-pending")
	if err != nil {
		p.stage += "-before-" + phase
	}
	return err
}

func (p *project) serve(ctx context.Context, file string) error {
	p.stage = "start-" + file
	env := p.env
	p.env = append(env, "TEST_CONFIG="+file)
	defer func() { p.env = env }()
	if _, err := p.compose(ctx, time.Minute, nil, "up", "-d", "--no-build", "--no-deps", "--force-recreate", "adapter"); err != nil {
		return err
	}
	id, err := p.compose(ctx, 10*time.Second, nil, "ps", "-q", "adapter")
	if err != nil || !digestPattern.MatchString(strings.TrimSpace(id)) {
		return errMismatch
	}
	p.id = strings.TrimSpace(id)
	p.stage = "hardening"
	const format = `{{json .HostConfig}} {{json .Config.User}} {{json .Mounts}}`
	raw, err := docker(ctx, 10*time.Second, nil, nil, "inspect", "--format", format, p.id)
	if err != nil {
		return err
	}
	var host struct {
		ReadonlyRootfs, Privileged   bool
		CapAdd, CapDrop, SecurityOpt []string
		NetworkMode, PidMode         string
	}
	var user string
	var mounts []struct {
		Type, Destination string
		RW                bool
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	if dec.Decode(&host) != nil || dec.Decode(&user) != nil || dec.Decode(&mounts) != nil || user != "10001:10001" ||
		!host.ReadonlyRootfs || host.Privileged || len(host.CapAdd) != 0 || !slices.Contains(host.CapDrop, "ALL") ||
		!slices.Contains(host.SecurityOpt, "no-new-privileges:true") || host.NetworkMode == "host" || host.PidMode == "host" {
		return errMismatch
	}
	for _, m := range mounts {
		if m.Type == "bind" || strings.Contains(m.Destination, "docker.sock") {
			return errMismatch
		}
		if m.RW && m.Destination != "/var/lib/alisa-ha-adapter" && m.Destination != "/var/lib/alisa-ha-installation" && m.Destination != "/run/alisa-ha-adapter" {
			return errMismatch
		}
	}
	return nil
}

type health struct {
	Live, Ready, Linked bool
	Connected           bool   `json:"ha_connected"`
	Snapshot            bool   `json:"snapshot_ready"`
	Credential          string `json:"ha_credential"`
	Backlog             int    `json:"callback_backlog"`
	Notify              string `json:"callback_credential"`
	Fault               string
	LastFault           string     `json:"last_fault"`
	LastSuccess         *time.Time `json:"last_success"`
	Expiry              time.Time  `json:"certificate_expiry"`
	ReloadFailed        bool       `json:"certificate_reload_failed"`
	Sources             []struct {
		Device, Property, Role, Entity, Fault string
		Selected                              bool
	}
}

func (h health) has(entity, role, fault string, selected bool) bool {
	for _, s := range h.Sources {
		if s.Entity == entity && s.Role == role && s.Fault == fault && s.Selected == selected {
			return true
		}
	}
	return false
}

func (p *project) await(ctx context.Context, stage string, within time.Duration, match func(health) bool) error {
	p.stage = "health-" + stage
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
			if json.Unmarshal([]byte(out), &h) != nil || !h.Live || h.Ready != (err == nil) || h.Linked != p.linked || h.Backlog != 0 || h.Notify != "unknown" || h.Expiry.IsZero() ||
				h.Ready != (h.Connected && h.Snapshot && h.Fault == "") || !h.Snapshot && len(h.Sources) != 0 ||
				h.Ready && (h.LastSuccess == nil || h.Credential != "accepted" || len(h.Sources) == 0) {
				return errMismatch
			}
			if match(h) {
				return nil
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	return ctx.Err()
}

func (p *project) ready(ctx context.Context) error {
	return p.await(ctx, "ready", 15*time.Second, func(h health) bool { return h.Ready })
}

func (p *project) logs(ctx context.Context) (string, error) {
	return docker(ctx, 10*time.Second, nil, nil, "logs", p.id)
}

var forbiddenLogTokens = []string{
	"__Host-alisa-pairing",
	"redirect_uri",
	"code_verifier",
	"client_secret",
	"refresh_token",
	"access_token",
	"csrf=",
	"code=",
	"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
	"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
	"unlink-42",
}

func (p *project) stop(ctx context.Context, crash bool) (string, error) {
	p.stage = "stop"
	action, code := "stop", "0"
	if crash {
		action, code = "kill", "137"
	}
	if _, err := p.compose(ctx, 40*time.Second, nil, action, "adapter"); err != nil {
		return "", err
	}
	result, err := docker(ctx, 10*time.Second, nil, nil, "wait", p.id)
	if err != nil || strings.TrimSpace(result) != code {
		return "", errMismatch
	}
	p.stage = "logs"
	logs, err := p.logs(ctx)
	if err != nil || !strings.Contains(logs, `"msg":"started"`) || !crash && !strings.Contains(logs, `"msg":"stopping","terminal_failure":false`) {
		return "", errMismatch
	}
	for _, needle := range forbiddenLogTokens {
		if strings.Contains(logs, needle) {
			return "", errMismatch
		}
	}
	// Report only a numeric summary. Never forward a log line.
	for line := range strings.SplitSeq(logs, "\n") {
		var event struct {
			Msg      string
			Duration time.Duration
		}
		if json.Unmarshal([]byte(line), &event) == nil && event.Msg == "action_status" {
			p.longestAction = max(p.longestAction, event.Duration)
		}
	}
	return logs, nil
}
