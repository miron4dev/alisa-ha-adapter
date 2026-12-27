package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// Build only the external client. The adapter comes from the production
// Dockerfile or an immutable local image, never from this Go test process.
func buildRunner(t *testing.T, ctx context.Context) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	path := filepath.Join(t.TempDir(), "runner")
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", path, "./runner")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatal("building Linux test runner failed")
	}
	binary, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("reading Linux test runner failed")
	}
	return binary
}

var (
	errUnsafeOutput = errors.New("unsafe output")
	errRegistry     = errors.New("registry request failed")
)

// Capture output for assertions only. A CLI diagnostic may contain private data.
func docker(ctx context.Context, timeout time.Duration, env []string, input []byte, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = env
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	output, err := cmd.Output()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if !safeOutput(string(output)) || !safeOutput(stderr.String()) {
		return "", errUnsafeOutput
	}
	if err != nil && args[0] == "compose" && (strings.Contains(stderr.String(), "failed to resolve reference") ||
		strings.Contains(stderr.String(), "failed to fetch anonymous token")) {
		return "", errRegistry
	}
	if args[0] == "compose" && slices.Contains(args, "run") && slices.Contains(args, "adapter") {
		output = append(output, stderr.Bytes()...)
	}
	return string(output), err
}

// Only fixed categories and numeric exit statuses may reach the test report.
func failureReason(err error) string {
	var exit *exec.ExitError
	switch {
	case errors.Is(err, errUnsafeOutput):
		return "unsafe-output"
	case errors.Is(err, errRegistry):
		return "registry"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &exit):
		return fmt.Sprintf("exit-%d", exit.ExitCode())
	default:
		return "command"
	}
}

var digestPattern = regexp.MustCompile("^[0-9a-f]{64}$")
var errInvalidImage = errors.New("invalid adapter image")

func imageID(ctx context.Context) (string, error) {
	id, supplied := os.LookupEnv("ADAPTER_IMAGE_ID")
	if !supplied {
		buildArgs := []string{"build", "--platform", "linux/amd64"}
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
	if strings.TrimSpace(out) != "sha256:"+digest+` linux/amd64 10001:10001 ["/usr/local/bin/alisa-ha-adapter"]` {
		return "", errInvalidImage
	}
	return digest, nil
}

type project struct {
	name          string
	env           []string
	stage         string
	id            string
	recovery      time.Duration
	longestAction time.Duration
	linked        bool
}

func newProject(digest string) *project {
	var env []string
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "COMPOSE_") && !strings.HasPrefix(v, "TEST_CONFIG=") && !strings.HasPrefix(v, "TEST_STATE_MODE=") {
			env = append(env, v)
		}
	}
	env = append(env, "ADAPTER_HOME=/unused", "ADAPTER_IMAGE_ID="+digest, "MOCK_PASSWORD="+rand.Text())
	return &project{name: "adapter-it-" + strings.ToLower(rand.Text()), env: env}
}

func (p *project) compose(ctx context.Context, timeout time.Duration, input []byte, args ...string) (string, error) {
	base := []string{"compose", "--env-file", "/dev/null", "-p", p.name, "-f", "../../compose.yaml", "-f", "compose.yaml"}
	return docker(ctx, timeout, p.env, input, append(base, args...)...)
}

func (p *project) runner(ctx context.Context, action string) error {
	p.stage = action
	_, err := p.compose(ctx, 90*time.Second, nil, "run", "--rm", "-T", "--no-deps", "runner", action)
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		reason := map[int]string{
			10: "certificate", 12: "dns", 13: "refused", 14: "timeout", 15: "assertion",
			16: "stream", 17: "subscription", 18: "response", 19: "journal",
		}[exit.ExitCode()]
		if exit.ExitCode() >= 40 && exit.ExitCode() < 90 {
			reason = fmt.Sprintf("reading-%d", exit.ExitCode()-40)
		}
		if reason != "" {
			p.stage += "-" + reason
		}
	}
	return err
}

// Stage one service per pinned dependency before any scenario. Compose can
// otherwise pull even a cached multi-platform digest on every single run.
func stageDependencies(t *testing.T, ctx context.Context, digest string) {
	t.Helper()
	p := newProject(digest)
	if _, err := p.compose(ctx, 4*time.Minute, nil, "pull", "--policy", "missing", "fixtures", "ha-rest"); err != nil {
		t.Fatalf("dependency pull failed (%s)", failureReason(err))
	}
}

func (p *project) start(ctx context.Context, binary []byte) error {
	p.stage = "fixtures"
	if _, err := p.compose(ctx, time.Minute, binary, "run", "--rm", "-T", "--no-deps", "fixtures"); err != nil {
		return err
	}
	p.stage = "startup"
	if _, err := p.compose(ctx, time.Minute, nil, "up", "--detach", "--no-build", "ha-rest", "simulator", "dialogs"); err != nil {
		return err
	}
	return p.runner(ctx, "prepare")
}

func (p *project) cli(ctx context.Context, wantCode int, want string, args ...string) error {
	return p.command(ctx, nil, wantCode, []string{want}, args...)
}

func (p *project) command(ctx context.Context, input []byte, wantCode int, wants []string, args ...string) error {
	p.stage = "cli-" + args[0]
	cmd := append([]string{"run", "--rm", "-T", "--no-deps", "adapter"}, args...)
	output, err := p.compose(ctx, 20*time.Second, input, cmd...)
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != wantCode) {
		return err
	}
	if err == nil && wantCode != 0 {
		return errors.New("unexpected CLI success")
	}
	if args[0] == "serve" && strings.Contains(output, `"msg":"started"`) {
		return errMismatch
	}
	for _, want := range wants {
		if !strings.Contains(output, want) {
			return errors.New("unexpected CLI output")
		}
	}
	return nil
}

func (p *project) remaining(ctx context.Context, args ...string) ([]string, error) {
	args = append(args, "--filter", "label=com.docker.compose.project="+p.name)
	out, err := docker(ctx, 10*time.Second, nil, nil, args...)
	return strings.Fields(out), err
}

func (p *project) clean(ctx context.Context) bool {
	for _, cmd := range [][]string{{"ps", "-aq"}, {"volume", "ls", "-q"}, {"network", "ls", "-q"}} {
		if items, err := p.remaining(ctx, cmd...); err != nil || len(items) != 0 {
			return false
		}
	}
	return true
}

func (p *project) close() error {
	// A killed Compose client can leave a one-off container running and "down"
	// can succeed despite a busy volume. Retry only within this random project.
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	for attempt := range 3 {
		if attempt > 0 {
			ids, err := p.remaining(ctx, "ps", "-aq", "--no-trunc")
			if err == nil && len(ids) > 0 {
				args := append([]string{"container", "rm", "--force", "--volumes"}, ids...)
				_, _ = docker(ctx, 15*time.Second, nil, nil, args...)
			}
		}
		_, err := p.compose(ctx, 20*time.Second, nil, "down", "--volumes", "--remove-orphans", "--timeout", "3")
		if err == nil && p.clean(ctx) {
			return nil
		}
		time.Sleep(time.Second)
	}
	return errors.New("teardown failed")
}

type scenario func(context.Context, *project) error

func (p *project) execute(ctx context.Context, binary []byte, scenario scenario) (err error) {
	defer func() {
		if failure := p.close(); failure != nil {
			p.stage = "teardown"
			err = failure
		}
	}()
	if err := p.start(ctx, binary); err != nil {
		return err
	}
	p.stage = "scenario"
	if err := scenario(ctx, p); err != nil {
		return err
	}
	return p.runner(ctx, "verify")
}

func (p *project) report(ctx context.Context, out io.Writer, name string, binary []byte, scenario scenario) bool {
	start := time.Now()
	err := p.execute(ctx, binary, scenario)
	status := "passed"
	if errors.Is(err, context.DeadlineExceeded) {
		status = p.stage + " timeout"
	} else if err != nil {
		status = p.stage + " failed"
	}
	if p.longestAction > 0 {
		fmt.Fprintf(out, "Longest recorded action %.3fs\n", p.longestAction.Seconds())
	}
	if p.recovery > 0 {
		fmt.Fprintf(out, "HA recovery %.2fs\n", p.recovery.Seconds())
	}
	line := fmt.Sprintf("%s %s %.2fs\n", name, status, time.Since(start).Seconds())
	if !safeOutput(line) {
		fmt.Fprintln(out, "unsafe report suppressed")
		return false
	}
	fmt.Fprint(out, line)
	return err == nil
}
