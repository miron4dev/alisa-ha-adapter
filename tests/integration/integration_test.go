package integration

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"
)

var withDocker = flag.Bool("docker", false, "run the isolated Compose tests")

func smoke(ctx context.Context, p *project) error {
	if err := p.runner(ctx, "probe"); err != nil {
		return err
	}
	if err := p.cli(ctx, 0, "Usage: alisa-ha-adapter", "--help"); err != nil {
		return err
	}
	// Until MIR-33 the production CLI deliberately fails after local validation.
	return p.cli(ctx, 1, "Local configuration passed. Live HA checks and HTTPS serving are not implemented yet.",
		"check", "--config", "/etc/alisa-ha-adapter/adapter.yaml")
}

var scenarios = map[string]scenario{
	"smoke":     smoke,
	"simulator": func(ctx context.Context, p *project) error { return p.runner(ctx, "simulate") },
}

func selectScenarios(names string, registered map[string]scenario) ([]string, error) {
	requested := strings.Split(names, ",")
	if names == "full" {
		requested = make([]string, 33)
		for i := range requested {
			requested[i] = fmt.Sprintf("B%02d", i+1)
		}
	}
	seen := make(map[string]bool)
	for _, name := range requested {
		if registered[name] == nil || seen[name] {
			if names == "full" {
				return nil, fmt.Errorf("required scenario %s is missing", name)
			}
			return nil, fmt.Errorf("missing or duplicate scenario at position %d", len(seen)+1)
		}
		seen[name] = true
	}
	return requested, nil
}

func dockerContext(t *testing.T) context.Context {
	t.Helper()
	if !*withDocker {
		t.Skip("use make integration or make integration-check")
	}
	ctx, stop := signal.NotifyContext(t.Context(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	t.Cleanup(stop)
	// Reserve time for independent teardown before the Go test timeout.
	if deadline, ok := t.Deadline(); ok {
		bounded, cancel := context.WithDeadline(ctx, deadline.Add(-2*time.Minute))
		t.Cleanup(cancel)
		return bounded
	}
	return ctx
}

func TestIntegration(t *testing.T) {
	ctx := dockerContext(t)
	names, ok := os.LookupEnv("SCENARIOS")
	if !ok {
		names = "full"
	}
	requested, err := selectScenarios(names, scenarios)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := imageID(ctx)
	if err != nil {
		t.Fatal("adapter image check failed")
	}
	fmt.Println("Testing sha256:" + digest)
	binary := buildRunner(t, ctx)
	for _, name := range requested {
		if !newProject(digest).report(ctx, os.Stdout, name, binary, scenarios[name]) {
			t.FailNow()
		}
	}
}
