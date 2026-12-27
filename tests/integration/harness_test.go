package integration

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// Keep the checked images and the complete focused suite in the same CI job.
func TestContainerGate(t *testing.T) {
	raw, err := os.ReadFile("../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct {
				Run string
				Env map[string]string
			}
		}
	}
	if err := yaml.Unmarshal(raw, &workflow); err != nil {
		t.Fatal(err)
	}
	for _, step := range workflow.Jobs["container"].Steps {
		names, ok := strings.CutPrefix(step.Run, "make integration SCENARIOS=")
		if !ok {
			continue
		}
		selected, err := selectScenarios(names, scenarios)
		if err != nil || len(selected) != len(scenarios) {
			t.Errorf("CI must run every registered scenario once: %v", err)
		}
		if step.Env["ADAPTER_IMAGE_ID"] != "${{ steps.container.outputs.image }}" ||
			step.Env["BROKER_IMAGE_ID"] != "${{ steps.container.outputs.broker_image }}" {
			t.Error("integration requires both checked image IDs")
		}
		return
	}
	t.Fatal("missing integration step")
}

func TestReleaseRegistration(t *testing.T) {
	registered := map[string]scenario{}
	for n := 1; n <= 33; n++ {
		registered[fmt.Sprintf("B%02d", n)] = smoke
	}
	if names, err := selectScenarios("full", registered); err != nil || len(names) != 33 {
		t.Fatal("complete suite rejected")
	}
	for name := range registered {
		registered[name] = nil
		if _, err := selectScenarios("full", registered); err == nil {
			t.Fatalf("missing %s accepted", name)
		}
		registered[name] = smoke
	}
}

func TestSelection(t *testing.T) {
	for _, names := range []string{"", "smoke,smoke", "smoke,B34", "smoke,"} {
		if _, err := selectScenarios(names, scenarios); err == nil {
			t.Fatal("invalid selection accepted")
		}
	}
}

func TestInvalidImage(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, id := range []string{"", "latest", strings.Repeat("a", 63), strings.Repeat("a", 65), strings.Repeat("g", 64)} {
		t.Setenv("ADAPTER_IMAGE_ID", id)
		if _, err := imageID(t.Context()); !errors.Is(err, errInvalidImage) {
			t.Fatal("invalid ID must fail before Docker runs")
		}
	}
}

func TestHarness(t *testing.T) {
	ctx := dockerContext(t)
	if os.Getenv("ADAPTER_IMAGE_ID") == "" {
		t.Fatal("supply the prebuilt production image ID")
	}
	digest, err := imageID(ctx)
	if err != nil {
		t.Fatal("prebuilt adapter image check failed")
	}
	stageDependencies(t, ctx, digest)
	binary := buildRunner(t, ctx)
	exercise := func(t *testing.T, fn scenario, outcome string) {
		t.Helper()
		p := newProject(digest)
		var output strings.Builder
		passed := p.report(ctx, &output, "smoke", binary, fn)
		if !p.clean(ctx) {
			t.Fatal("test project resources remain")
		}
		pattern := regexp.MustCompile("^smoke " + outcome + ` [0-9]+\.[0-9]{2}s\n$`)
		if passed != (outcome == "passed") || !pattern.MatchString(output.String()) {
			// Never include captured diagnostics in a failed redaction check.
			t.Fatalf("unexpected result at stage %s", p.stage)
		}
	}
	t.Run("fresh roots", func(t *testing.T) {
		roots := map[string]bool{}
		for range 2 {
			exercise(t, func(ctx context.Context, p *project) error {
				if err := smoke(ctx, p); err != nil {
					return err
				}
				out, err := p.compose(ctx, time.Minute, nil, "run", "--rm", "-T", "--no-deps", "--entrypoint", "sha256sum", "runner",
					"/roots/ha.pem", "/roots/dialogs.pem", "/roots/adapter.pem")
				for _, field := range strings.Fields(out) {
					if digestPattern.MatchString(field) {
						roots[field] = true
					}
				}
				return err
			}, "passed")
		}
		if len(roots) != 6 {
			t.Fatal("expected six distinct roots")
		}
	})
	t.Run("inverted subscription", func(t *testing.T) {
		exercise(t, func(ctx context.Context, p *project) error {
			if err := p.init(ctx); err != nil {
				return err
			}
			if err := p.startReady(ctx); err != nil {
				return err
			}
			if _, err := p.stop(ctx, false); err != nil {
				return err
			}
			// Deliberately demand the studio filter (one extra entity).
			return p.runner(ctx, "end-studio")
		}, "end-studio-subscription failed")
	})
	t.Run("inverted lifecycle", func(t *testing.T) {
		exercise(t, func(ctx context.Context, p *project) error {
			if err := p.init(ctx); err != nil {
				return err
			}
			if err := p.startReady(ctx); err != nil {
				return err
			}
			if err := p.finish(ctx, false); err != nil {
				return err
			}
			// Simulate an interrupted revocation ("marker":"revoking").
			if err := p.offline(ctx, nil, `sed 's/"marker":"clean"/"marker":"revoking"/' /installation/installation.json > /offline/revoking && cp /offline/revoking /installation/installation.json && chmod 0600 /installation/installation.json`); err != nil {
				return err
			}
			if err := p.rejected(ctx); err != nil {
				return err
			}
			// Invert the CLI exit assertion on the next unclean start.
			if err := p.configCLI(ctx, "serve", "adapter", 0); err != nil {
				var exit *exec.ExitError
				if errors.As(err, &exit) && exit.ExitCode() == 1 {
					p.stage = "unclean-start"
				}
				return err
			}
			return nil
		}, "unclean-start failed")
	})
	t.Run("offline store without a grant", func(t *testing.T) {
		exercise(t, func(ctx context.Context, p *project) error {
			if err := p.init(ctx); err != nil {
				return err
			}
			return p.seedPending(ctx, "installation")
		}, "store-seed-pending-missing-grant-before-installation failed")
	})
	t.Run("failed assertion", func(t *testing.T) {
		exercise(t, func(context.Context, *project) error { return errors.New("mir38-private diagnostic") }, "scenario failed")
	})
	t.Run("unreachable dependency", func(t *testing.T) {
		exercise(t, func(ctx context.Context, p *project) error {
			_, err := p.compose(ctx, time.Minute, nil, "stop", "-t", "1", "ha-rest")
			return err
		}, "verify-(dns|refused|timeout) failed")
	})
	t.Run("extra matched service write", func(t *testing.T) {
		exercise(t, func(ctx context.Context, p *project) error { return p.runner(ctx, "extra-write") }, "extra-write-journal failed")
	})
	t.Run("unexpected request", func(t *testing.T) {
		exercise(t, func(ctx context.Context, p *project) error { return p.runner(ctx, "unexpected") }, "verify-assertion failed")
	})
	t.Run("blocked admin", func(t *testing.T) {
		exercise(t, func(ctx context.Context, p *project) error { return p.runner(ctx, "blocked-admin") }, "verify-assertion failed")
	})
	t.Run("timeout", func(t *testing.T) {
		exercise(t, func(ctx context.Context, p *project) error {
			_, err := p.compose(ctx, 2*time.Second, nil, "run", "--rm", "-T", "--no-deps", "--entrypoint", "sleep", "runner", "90")
			return err
		}, "scenario timeout")
	})
	t.Run("crash", func(t *testing.T) {
		exercise(t, func(ctx context.Context, p *project) error {
			_, err := p.compose(ctx, time.Minute, nil, "run", "--rm", "-T", "--no-deps", "--entrypoint", "sh", "runner", "-c", "exit 137")
			return err
		}, "scenario failed")
	})
}

func TestBootstrapRegistration(t *testing.T) {
	if _, err := selectScenarios("bootstrap,subscription,recovery,tls,storage,pairing,tokens,replay,restore,identity,discovery", scenarios); err != nil {
		t.Fatal(err)
	}
}

func TestRedaction(t *testing.T) {
	for _, s := range []string{"Bearer mir38-ha_token-private", "-----BEGIN PRIVATE KEY-----", "https://ha.test/?code=mir38-code"} {
		if safeOutput(s) {
			t.Fatal("secret passed redaction check")
		}
	}
	if !safeOutput("HA authentication failed") {
		t.Fatal("safe diagnostic rejected")
	}
}

// Every helper must use an image staged before the suite, including
// one-off Compose runs outside project.compose in the broker scenario.
func TestLocalScenarioImages(t *testing.T) {
	staged := make(map[string]bool)
	for _, file := range []string{"compose.yaml", "compose.broker.yaml"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var overlay struct {
			Services map[string]struct {
				Image string
				Pull  string `yaml:"pull_policy"`
			}
		}
		if err := yaml.Unmarshal(raw, &overlay); err != nil {
			t.Fatal(err)
		}
		if file == "compose.yaml" {
			for _, name := range []string{"fixtures", "ha-rest"} {
				image := overlay.Services[name].Image
				_, digest, ok := strings.Cut(image, "@sha256:")
				if !ok || !digestPattern.MatchString(digest) {
					t.Fatalf("%s must be pinned by digest", name)
				}
				staged[image] = true
			}
		}
		for name, service := range overlay.Services {
			if name == "adapter" || name == "broker" {
				continue // Production Compose files own these images.
			}
			if !staged[service.Image] || service.Pull != "never" {
				t.Errorf("%s service %s must use a staged image without pulling", file, name)
			}
		}
	}
}

func TestOfflineStoreDiagnostics(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	for _, tc := range []struct{ script, want string }{
		{"echo 'failed to resolve reference: 502 Bad Gateway' >&2; exit 1", "registry"},
		{"echo mir38-private >&2; exit 1", "unsafe-output"},
		{"echo 'untrusted detail' >&2; exit 15", "assertion"},
		{"exit 20", "read-pair"},
		{"exit 21", "missing-grant"},
		{"exit 22", "write-pair"},
		{"exit 137", "exit-137"},
	} {
		if err := os.WriteFile(dir+"/docker", []byte("#!/bin/sh\n"+tc.script+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
		p := newProject("")
		if err := p.offlineStore(t.Context(), "seed-pending"); err == nil || p.stage != "store-seed-pending-"+tc.want {
			t.Errorf("expected sanitized %s failure", tc.want)
		}
	}
}
