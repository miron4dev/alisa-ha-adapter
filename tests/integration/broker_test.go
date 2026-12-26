package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

func brokerImageID(ctx context.Context) (string, error) {
	id, supplied := os.LookupEnv("BROKER_IMAGE_ID")
	if !supplied {
		buildArgs := []string{"build", "--platform", "linux/amd64", "--target", "broker"}
		if rev, err := exec.CommandContext(ctx, "git", "rev-parse", "--short=12", "HEAD").Output(); err == nil {
			if commit := strings.TrimSpace(string(rev)); commit != "" {
				buildArgs = append(buildArgs, "--build-arg", "COMMIT="+commit)
			}
		}
		buildArgs = append(buildArgs, "--load", "--quiet", "../..")
		out, err := docker(ctx, 8*time.Minute, nil, nil, buildArgs...)
		if err != nil {
			return "", err
		}
		id = strings.TrimSpace(out)
	}
	digest := strings.TrimPrefix(id, "sha256:")
	if !digestPattern.MatchString(digest) {
		return "", errInvalidImage
	}
	const format = `{{.Id}} {{.Os}}/{{.Architecture}} {{.Config.User}} {{json .Config.Entrypoint}}`
	out, err := docker(ctx, time.Minute, nil, nil, "image", "inspect", "--format", format, "sha256:"+digest)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(out) != "sha256:"+digest+` linux/amd64 10001:10001 ["/usr/local/bin/alisa-ha-broker"]` {
		return "", errInvalidImage
	}
	return digest, nil
}

// brokerScenario runs a full 3-network black-box Docker Compose scenario
// exercising production linux/amd64 alisa-ha-adapter and alisa-ha-broker images:
//   - Zero host files, zero HA credentials/entities & zero HA network route in DMZ Adapter
//   - Fail-closed broker init & client admission (admit-client)
//   - Discovery, query, write-blocked pre-confirmation, confirm-limits, confirmed action + replay
//   - In-flight revoke-client through the production CLI while the simulator holds the POST
//   - Key rotation (admit-client --rotate-ttl + extend-rotation) + clean online revoke-client after a completed action
//   - Offline broker recover rotating fp_key -> Adapter B28 durable revocation (401 on old bearer)
func brokerScenario(ctx context.Context, p *project) error {
	p.stage = "broker-image"
	adapterDigest := ""
	for _, kv := range p.env {
		if v, ok := strings.CutPrefix(kv, "ADAPTER_IMAGE_ID="); ok {
			adapterDigest = v
		}
	}
	if adapterDigest == "" {
		return errors.New("missing ADAPTER_IMAGE_ID")
	}
	brokerDigest, err := brokerImageID(ctx)
	if err != nil {
		return fmt.Errorf("broker image check: %w", err)
	}

	p.stage = "broker-build-runner"
	tmpDir, err := os.MkdirTemp("", "broker-runner-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	runnerPath := filepath.Join(tmpDir, "runner")
	buildCmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", runnerPath, "./runner")
	buildCmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	if out, berr := buildCmd.CombinedOutput(); berr != nil {
		return fmt.Errorf("build broker runner: %w: %s", berr, string(out))
	}
	runnerBytes, err := os.ReadFile(runnerPath)
	if err != nil {
		return err
	}

	projName := "broker-it-" + strings.ToLower(rand.Text()[:8])
	baseEnv := append(os.Environ(),
		"ADAPTER_IMAGE_ID="+adapterDigest,
		"BROKER_IMAGE_ID="+brokerDigest,
		"ADAPTER_HOME=/unused",
		"BROKER_HOME=/unused",
	)

	composeCmd := func(runCtx context.Context, extraEnv []string, args ...string) *exec.Cmd {
		fullArgs := append([]string{
			"compose", "--env-file", "/dev/null", "-p", projName,
			"-f", "../../compose.yaml",
			"-f", "../../compose.broker.yaml",
			"-f", "compose.broker.yaml",
		}, args...)
		cmd := exec.CommandContext(runCtx, "docker", fullArgs...)
		cmd.Env = append(append([]string(nil), baseEnv...), extraEnv...)
		return cmd
	}
	composeRun := func(extraEnv []string, stdin []byte, args ...string) (string, int, error) {
		cmd := composeCmd(ctx, extraEnv, args...)
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		var outBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &outBuf
		err := cmd.Run()
		code := 0
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else {
				code = -1
			}
		}
		return outBuf.String(), code, err
	}
	defer func() {
		downCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(downCtx, "docker", "compose", "--env-file", "/dev/null", "-p", projName,
			"-f", "../../compose.yaml", "-f", "../../compose.broker.yaml", "-f", "compose.broker.yaml",
			"down", "-v", "--remove-orphans")
		cmd.Env = baseEnv
		_ = cmd.Run()
	}()

	// 1. Seed named volumes inside isolated Linux container (no host bind-mounts).
	p.stage = "broker-fixtures"
	fixOut, code, err := composeRun(nil, runnerBytes, "run", "--rm", "-T", "--no-deps", "broker-fixtures")
	if err != nil || code != 0 {
		return fmt.Errorf("broker fixtures (code=%d): %w: %s", code, err, fixOut)
	}
	var spki1, spki2 string
	for _, line := range strings.Split(fixOut, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "SPKI1="); ok {
			spki1 = v
		}
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "SPKI2="); ok {
			spki2 = v
		}
	}
	if !digestPattern.MatchString(spki1) || !digestPattern.MatchString(spki2) {
		return errors.New("broker fixtures did not emit valid SPKI hashes")
	}

	// 2. Start HA simulator on isolated `home` network.
	p.stage = "broker-ha-sim"
	if out, _, err := composeRun(nil, nil, "up", "-d", "--no-build", "ha-sim"); err != nil {
		return fmt.Errorf("start ha-sim: %w: %s", err, out)
	}

	// 3. Broker offline init, check (retry briefly while ha-sim binds :8123), and serve.
	p.stage = "broker-init"
	if out, code, err := composeRun(nil, nil, "run", "--rm", "-T", "--no-deps", "broker", "init", "--config", "/etc/alisa-ha-broker/broker.yaml"); err != nil || code != 0 {
		return fmt.Errorf("broker init (code=%d): %w: %s", code, err, out)
	}
	p.stage = "broker-check"
	checkDeadline := time.Now().Add(15 * time.Second)
	var lastCheckOut string
	var lastCheckErr error
	checkOK := false
	for time.Now().Before(checkDeadline) {
		out, code, err := composeRun(nil, nil, "run", "--rm", "-T", "--no-deps", "broker", "check", "--config", "/etc/alisa-ha-broker/broker.yaml")
		if err == nil && code == 0 {
			checkOK = true
			break
		}
		lastCheckOut, lastCheckErr = out, err
		time.Sleep(250 * time.Millisecond)
	}
	if !checkOK {
		return fmt.Errorf("broker check failed: %w: %s", lastCheckErr, lastCheckOut)
	}
	p.stage = "broker-serve"
	if out, _, err := composeRun(nil, nil, "up", "-d", "--no-build", "broker"); err != nil {
		return fmt.Errorf("start broker: %w: %s", err, out)
	}
	p.stage = "broker-health"
	deadline := time.Now().Add(20 * time.Second)
	brokerReady := false
	for time.Now().Before(deadline) {
		if _, code, err := composeRun(nil, nil, "exec", "-T", "broker", "/usr/local/bin/alisa-ha-broker", "health"); err == nil && code == 0 {
			brokerReady = true
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !brokerReady {
		return errors.New("broker never became healthy")
	}

	// 4. Adapter offline init + check MUST FAIL before admit-client.
	p.stage = "adapter-init"
	if out, code, err := composeRun(nil, nil, "run", "--rm", "-T", "--no-deps", "adapter", "init", "--config", "/etc/alisa-ha-adapter/adapter.yaml"); err != nil || code != 0 {
		return fmt.Errorf("adapter init (code=%d): %w: %s", code, err, out)
	}
	p.stage = "adapter-check-pre-admit"
	time.Sleep(1 * time.Second)
	if _, code, err := composeRun(nil, nil, "run", "--rm", "-T", "--no-deps", "adapter", "check", "--config", "/etc/alisa-ha-adapter/adapter.yaml"); err == nil || code == 0 {
		return errors.New("adapter check succeeded before client SPKI admission")
	}

	// 5. Admit Adapter SPKI on Broker -> Adapter check passes -> start Adapter serve.
	p.stage = "broker-admit-spki1"
	if out, code, err := composeRun(nil, nil, "exec", "-T", "broker", "/usr/local/bin/alisa-ha-broker", "admit-client", "--spki", spki1); err != nil || code != 0 {
		return fmt.Errorf("admit-client spki1 (code=%d): %w: %s", code, err, out)
	}
	p.stage = "adapter-check-post-admit"
	time.Sleep(1 * time.Second)
	if out, code, err := composeRun(nil, nil, "run", "--rm", "-T", "--no-deps", "adapter", "check", "--config", "/etc/alisa-ha-adapter/adapter.yaml"); err != nil || code != 0 {
		return fmt.Errorf("adapter check after admission (code=%d): %w: %s", code, err, out)
	}
	p.stage = "adapter-serve"
	if out, _, err := composeRun(nil, nil, "up", "-d", "--no-build", "adapter"); err != nil {
		return fmt.Errorf("start adapter: %w: %s", err, out)
	}

	// Verify network isolation: adapter container MUST NOT be attached to `home` network.
	p.stage = "adapter-network-isolation"
	netOut, _, err := composeRun(nil, nil, "ps", "-q", "adapter")
	if err != nil {
		return fmt.Errorf("ps adapter: %w", err)
	}
	adapterCID := strings.TrimSpace(netOut)
	inspectOut, err := docker(ctx, 10*time.Second, nil, nil, "container", "inspect", "--format", "{{json .NetworkSettings.Networks}}", adapterCID)
	if err != nil {
		return fmt.Errorf("inspect adapter networks: %w", err)
	}
	var nets map[string]any
	if err := json.Unmarshal([]byte(inspectOut), &nets); err != nil {
		return err
	}
	for netName := range nets {
		if strings.HasSuffix(netName, "_home") {
			return fmt.Errorf("isolation violation: adapter attached to home network %q", netName)
		}
	}

	// Wait for Adapter health ready=true.
	p.stage = "adapter-health"
	deadline = time.Now().Add(20 * time.Second)
	adapterReady := false
	for time.Now().Before(deadline) {
		if _, code, err := composeRun(nil, nil, "exec", "-T", "adapter", "/usr/local/bin/alisa-ha-adapter", "health"); err == nil && code == 0 {
			adapterReady = true
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !adapterReady {
		return errors.New("adapter never became ready through broker")
	}

	// 6. Link household via Adapter TTY link + DMZ probe OAuth exchange.
	p.stage = "adapter-link"
	linkOut, err := docker(ctx, 10*time.Second, nil, nil, "exec", "-t", adapterCID, "/usr/local/bin/alisa-ha-adapter", "link")
	if err != nil {
		return fmt.Errorf("adapter link: %w: %s", err, linkOut)
	}
	linkOut = strings.ReplaceAll(linkOut, "\r\n", "\n")
	pinMatch := regexp.MustCompile(`[0-9]{8}`).FindString(linkOut)
	if pinMatch == "" {
		return fmt.Errorf("adapter link did not output 8-digit PIN: %q", linkOut)
	}
	p.stage = "probe-link"
	if out, code, err := composeRun([]string{"BROKER_PROBE_MODE=link", "BROKER_PROBE_PIN=" + pinMatch}, nil, "run", "--rm", "-T", "--no-deps", "runner", "broker-probe"); err != nil || code != 0 {
		return fmt.Errorf("probe link (code=%d): %w: %s", code, err, out)
	}

	// 7. Discovery, query, and action BEFORE confirm-limits (0 HA POSTs).
	p.stage = "probe-discovery"
	if out, code, err := composeRun([]string{"BROKER_PROBE_MODE=discovery"}, nil, "run", "--rm", "-T", "--no-deps", "runner", "broker-probe"); err != nil || code != 0 {
		return fmt.Errorf("probe discovery (code=%d): %w: %s", code, err, out)
	}
	p.stage = "probe-query"
	if out, code, err := composeRun([]string{"BROKER_PROBE_MODE=query"}, nil, "run", "--rm", "-T", "--no-deps", "runner", "broker-probe"); err != nil || code != 0 {
		return fmt.Errorf("probe query (code=%d): %w: %s", code, err, out)
	}
	p.stage = "probe-locked-action"
	if out, code, err := composeRun([]string{"BROKER_PROBE_MODE=locked-action"}, nil, "run", "--rm", "-T", "--no-deps", "runner", "broker-probe"); err != nil || code != 0 {
		return fmt.Errorf("probe locked-action (code=%d): %w: %s", code, err, out)
	}

	// 8. Confirm thermostat limits on Broker -> confirmed action + cached replay (1 HA POST).
	p.stage = "broker-confirm-limits"
	preview, previewCode, _ := composeRun(nil, []byte("CONFIRM\n"), "exec", "-T", "broker", "/usr/local/bin/alisa-ha-broker", "confirm-limits")
	digest := regexp.MustCompile(`Limits digest: +([0-9a-f]{64})`).FindStringSubmatch(preview)
	if previewCode != 1 || len(digest) != 2 || !strings.Contains(preview, "--expect-digest") {
		return fmt.Errorf("noninteractive confirmation: code=%d %s", previewCode, preview)
	}
	if out, code, err := composeRun(nil, nil, "exec", "-T", "broker", "/usr/local/bin/alisa-ha-broker", "confirm-limits", "--expect-digest", digest[1]); err != nil || code != 0 {
		return fmt.Errorf("broker confirm-limits (code=%d): %w: %s", code, err, out)
	}
	p.stage = "probe-confirmed-action"
	time.Sleep(1 * time.Second)
	if out, code, err := composeRun([]string{"BROKER_PROBE_MODE=confirmed-action-and-replay"}, nil, "run", "--rm", "-T", "--no-deps", "runner", "broker-probe"); err != nil || code != 0 {
		return fmt.Errorf("probe confirmed-action (code=%d): %w: %s", code, err, out)
	}

	// Revoke only after the simulator observes the POST. Keep the runner
	// unprivileged and execute the real operator command from the host.
	p.stage = "broker-wait-held-post"
	probeCtx, cancelProbe := context.WithTimeout(ctx, 20*time.Second)
	defer cancelProbe()
	probe := composeCmd(probeCtx, []string{"BROKER_PROBE_MODE=held-action"}, "run", "--rm", "-T", "--no-deps", "runner", "broker-probe")
	stdout, err := probe.StdoutPipe()
	if err != nil {
		return err
	}
	if err := probe.Start(); err != nil {
		return err
	}
	lines := bufio.NewScanner(stdout)
	if !lines.Scan() || lines.Text() != "POST_HELD" {
		cancelProbe()
		_ = probe.Wait()
		return errors.New("missing simulator POST barrier")
	}
	warning, exitCode, _ := composeRun(nil, nil, "exec", "-T", "broker", "/usr/local/bin/alisa-ha-broker", "revoke-client", "--spki", spki1)
	p.stage = "broker-in-flight-result"
	if err := probe.Wait(); err != nil {
		return errors.New("held action did not return an uncertain result with exactly one additional POST")
	}
	p.stage = "broker-revoke-warning"
	if exitCode != 3 || !strings.Contains(warning, "writes_already_handed_off=1 ") || !strings.Contains(warning, "verify physical heating state directly") {
		return fmt.Errorf("expected one in-flight write and exit 3, got exit %d", exitCode)
	}

	p.stage = "broker-readmit-after-warning"
	if _, code, err := composeRun(nil, nil, "exec", "-T", "broker", "/usr/local/bin/alisa-ha-broker", "admit-client", "--spki", spki1); err != nil || code != 0 {
		return errors.New("failed to restore synthetic client for rotation")
	}

	// 9. Key rotation + extend-rotation + clean online revoke after the action settled.
	p.stage = "broker-rotate-admit"
	if out, code, err := composeRun(nil, nil, "exec", "-T", "broker", "/usr/local/bin/alisa-ha-broker", "admit-client", "--spki", spki2, "--rotate-ttl", "12h"); err != nil || code != 0 {
		return fmt.Errorf("admit-client rotate spki2 (code=%d): %w: %s", code, err, out)
	}
	p.stage = "broker-extend-rotation"
	if out, code, err := composeRun(nil, nil, "exec", "-T", "broker", "/usr/local/bin/alisa-ha-broker", "extend-rotation", "--spki", spki1, "--ttl", "24h"); err != nil || code != 0 {
		return fmt.Errorf("extend-rotation spki1 (code=%d): %w: %s", code, err, out)
	}
	p.stage = "broker-revoke-completed"
	if out, code, _ := composeRun(nil, nil, "exec", "-T", "broker", "/usr/local/bin/alisa-ha-broker", "revoke-client", "--spki", spki1); code != 0 {
		return fmt.Errorf("revoke-client after completed write expected exit 0, got %d: %s", code, out)
	}

	// 10. Stop Broker, run offline revoke-client + offline recover (rotates fp_key -> new installation_fp),
	//     restart Broker, re-admit spki1 -> Adapter MUST detect B28 and durably revoke old grant (401).
	p.stage = "broker-stop"
	if out, _, err := composeRun(nil, nil, "stop", "broker"); err != nil {
		return fmt.Errorf("stop broker: %w: %s", err, out)
	}
	p.stage = "broker-offline-revoke"
	if out, code, err := composeRun(nil, nil, "run", "--rm", "-T", "--no-deps", "broker", "revoke-client", "--config", "/etc/alisa-ha-broker/broker.yaml"); err != nil || code != 0 {
		return fmt.Errorf("offline revoke-client (code=%d): %w: %s", code, err, out)
	}
	p.stage = "broker-recover"
	if out, code, err := composeRun(nil, []byte("RECOVER\n"), "run", "--rm", "-T", "--no-deps", "broker", "recover", "--config", "/etc/alisa-ha-broker/broker.yaml"); err != nil || code != 0 {
		return fmt.Errorf("broker recover (code=%d): %w: %s", code, err, out)
	}
	p.stage = "broker-restart"
	if out, _, err := composeRun(nil, nil, "up", "-d", "--no-build", "broker"); err != nil {
		return fmt.Errorf("restart broker: %w: %s", err, out)
	}
	p.stage = "broker-restart-health"
	deadline = time.Now().Add(20 * time.Second)
	brokerReady = false
	for time.Now().Before(deadline) {
		if _, code, err := composeRun(nil, nil, "exec", "-T", "broker", "/usr/local/bin/alisa-ha-broker", "health"); err == nil && code == 0 {
			brokerReady = true
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !brokerReady {
		return errors.New("restarted broker never became healthy")
	}
	p.stage = "broker-readmit"
	if out, code, err := composeRun(nil, nil, "exec", "-T", "broker", "/usr/local/bin/alisa-ha-broker", "admit-client", "--spki", spki1); err != nil || code != 0 {
		return fmt.Errorf("re-admit spki1 (code=%d): %w: %s", code, err, out)
	}
	p.stage = "adapter-b28-wait"
	deadline = time.Now().Add(20 * time.Second)
	b28Done := false
	for time.Now().Before(deadline) {
		if out, code, err := composeRun(nil, nil, "exec", "-T", "adapter", "/usr/local/bin/alisa-ha-adapter", "health"); err == nil && code == 0 && strings.Contains(out, `"linked":false`) {
			b28Done = true
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !b28Done {
		return errors.New("adapter did not clear link after B28 broker recover installation_fp change")
	}
	p.stage = "probe-expect-401"
	if out, code, err := composeRun([]string{"BROKER_PROBE_MODE=expect-401"}, nil, "run", "--rm", "-T", "--no-deps", "runner", "broker-probe"); err != nil || code != 0 {
		return fmt.Errorf("probe expect-401 after B28 (code=%d): %w: %s", code, err, out)
	}
	return nil
}
