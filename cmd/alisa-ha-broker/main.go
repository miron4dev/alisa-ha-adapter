package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/broker"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
	"github.com/miron4dev/alisa-ha-adapter/internal/terminal"
)

var (
	version = "dev"
	commit  = "none"
)

func buildVersion() string {
	v, c := version, commit
	if v == "dev" && c == "none" {
		if info, ok := debug.ReadBuildInfo(); ok {
			if info.Main.Version != "" && info.Main.Version != "(devel)" {
				v = info.Main.Version
			}
			for _, s := range info.Settings {
				if s.Key == "vcs.revision" && len(s.Value) >= 12 {
					c = s.Value[:12]
				}
			}
		}
	}
	if c != "" && c != "none" {
		return "alisa-ha-broker " + v + " (" + c + ")"
	}
	return "alisa-ha-broker " + v
}

const usage = `Usage: alisa-ha-broker [command]

  help, -h, --help      Show this help
  version, --version    Print the broker version

  health                                            Print private readiness JSON
  confirm-limits [--expect-digest <64-hex>]         Review and confirm thermostat limits
  admit-client --spki <64-hex> [--rotate-ttl <dur>] [--config <file>]
  extend-rotation --spki <64-hex> --ttl <dur>       Extend expiring rotation key
  revoke-client [--spki <64-hex>|all] [--config <file>]
  check --config <file>                             Validate local config and HA reachability
  init --config <file>                              Initialize empty broker storage offline
  recover --config <file>                           Reset broker storage offline after confirmation
  serve --config <file>                             Run mTLS broker and private Unix control
`

func main() {
	log.SetOutput(io.Discard)
	os.Exit(runWithInput(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func runWithInput(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		args = []string{"help"}
	}
	switch args[0] {
	case "help", "-h", "--help":
		if len(args) != 1 {
			return badUsage(stderr)
		}
		_, _ = fmt.Fprint(stdout, usage)
		return 0
	case "version", "--version":
		if len(args) != 1 {
			return badUsage(stderr)
		}
		_, _ = fmt.Fprintln(stdout, buildVersion())
		return 0
	case "health":
		if len(args) != 1 {
			return badUsage(stderr)
		}
		ready, err := broker.ControlHealth(stdout)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 1
		}
		if !ready {
			return 1
		}
		return 0
	case "init", "recover", "check", "serve":
		if len(args) != 3 || args[1] != "--config" || args[2] == "" {
			return badUsage(stderr)
		}
		return runConfigCommand(args[0], args[2], stdin, stdout, stderr)
	case "admit-client":
		return runAdmitClient(args[1:], stdout, stderr)
	case "extend-rotation":
		return runExtendRotation(args[1:], stdout, stderr)
	case "revoke-client":
		return runRevokeClient(args[1:], stdout, stderr)
	case "confirm-limits":
		return runConfirmLimits(args[1:], stdin, stdout, stderr)
	default:
		return badUsage(stderr)
	}
}

func badUsage(stderr io.Writer) int {
	_, _ = fmt.Fprintln(stderr, "Invalid command or arguments.")
	_, _ = fmt.Fprint(stderr, usage)
	return 2
}

func runConfigCommand(cmd, cfgPath string, stdin io.Reader, stdout, stderr io.Writer) int {
	if cmd == "serve" {
		// On stdout and stderr the runtime otherwise exits on a broken
		// pipe. Let both audit workers count EPIPE without stopping serve.
		brokenPipe := make(chan os.Signal, 1)
		signal.Notify(brokenPipe, syscall.SIGPIPE)
		defer signal.Stop(brokenPipe)
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := broker.Serve(ctx, cfgPath, stderr, stdout); err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	c, err := broker.LoadConfig(cfgPath)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	reg, err := device.Compile(c.Devices)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	switch cmd {
	case "init":
		if err := broker.InitStore(c, reg); err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, "Initialized broker storage with empty client allowlist and locked thermostat writes.")
		return 0
	case "recover":
		_, _ = fmt.Fprintln(stderr, "Reset broker storage, rotate fp_key, clear admitted clients and lock all thermostat writes? Type RECOVER to confirm.")
		answer, err := bufio.NewReader(io.LimitReader(stdin, int64(len("RECOVER\r\n")))).ReadString('\n')
		if err != nil || (answer != "RECOVER\n" && answer != "RECOVER\r\n") {
			_, _ = fmt.Fprintln(stderr, "Recovery cancelled.")
			return 1
		}
		if err := broker.RecoverStore(c, reg); err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, "Verified fresh broker storage. Re-admit client, confirm limits and re-link Yandex.")
		return 0
	case "check":
		return runCheck(c, reg, stdout, stderr)
	default:
		return badUsage(stderr)
	}
}

func runCheck(c *broker.Config, reg *device.Registry, stdout, stderr io.Writer) int {
	client, err := homeassistant.New(c.HomeAssistant.HomeAssistant(), reg)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if reg.NeedsTemperatureUnit() {
		unit, err := client.TemperatureUnit(ctx)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "HA unit check failed: %v\n", err)
			return 1
		}
		if unit != device.Temperature.Unit().HA {
			_, _ = fmt.Fprintf(stderr, "Incompatible HA temperature unit: %s\n", unit)
			return 1
		}
	}
	for _, entity := range reg.Subscription() {
		if _, err := client.Read(ctx, entity); err != nil {
			_, _ = fmt.Fprintf(stderr, "HA entity %s check failed: %v\n", entity, err)
			return 1
		}
	}
	_, _ = fmt.Fprintln(stdout, "Broker config and Home Assistant sources verified (read-only).")
	return 0
}

func runAdmitClient(args []string, stdout, stderr io.Writer) int {
	var spki, cfgPath string
	var rotateTTL time.Duration
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--spki":
			if i+1 >= len(args) {
				return badUsage(stderr)
			}
			spki = args[i+1]
			i++
		case "--rotate-ttl":
			if i+1 >= len(args) {
				return badUsage(stderr)
			}
			d, err := time.ParseDuration(args[i+1])
			if err != nil {
				return badUsage(stderr)
			}
			rotateTTL = d
			i++
		case "--config":
			if i+1 >= len(args) {
				return badUsage(stderr)
			}
			cfgPath = args[i+1]
			i++
		default:
			return badUsage(stderr)
		}
	}
	if spki == "" {
		return badUsage(stderr)
	}
	if cfgPath != "" {
		c, err := broker.LoadConfig(cfgPath)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 1
		}
		if err := broker.OfflineAdmitClient(c, spki, rotateTTL, time.Now()); err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, "Client SPKI admitted offline.")
		return 0
	}
	if err := broker.ControlAdmitClient(spki, rotateTTL); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, "Client SPKI admitted.")
	return 0
}

func runExtendRotation(args []string, stdout, stderr io.Writer) int {
	var spki string
	var ttl time.Duration
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--spki":
			if i+1 >= len(args) {
				return badUsage(stderr)
			}
			spki = args[i+1]
			i++
		case "--ttl":
			if i+1 >= len(args) {
				return badUsage(stderr)
			}
			d, err := time.ParseDuration(args[i+1])
			if err != nil {
				return badUsage(stderr)
			}
			ttl = d
			i++
		default:
			return badUsage(stderr)
		}
	}
	if spki == "" || ttl <= 0 {
		return badUsage(stderr)
	}
	if err := broker.ControlExtendRotation(spki, ttl); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, "Rotation grace window extended.")
	return 0
}

func runRevokeClient(args []string, stdout, stderr io.Writer) int {
	target := "all"
	var cfgPath string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--spki":
			if i+1 >= len(args) {
				return badUsage(stderr)
			}
			target = args[i+1]
			i++
		case "--config":
			if i+1 >= len(args) {
				return badUsage(stderr)
			}
			cfgPath = args[i+1]
			i++
		default:
			return badUsage(stderr)
		}
	}
	if cfgPath != "" {
		c, err := broker.LoadConfig(cfgPath)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 1
		}
		removed, rem, err := broker.OfflineRevokeClient(c, target)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "Revoked offline: removed=%d remaining=%d\n", removed, rem)
		return 0
	}
	res, code, err := broker.ControlRevokeClient(target)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		if !res.Persisted && !errors.Is(err, broker.ErrNotFound) {
			_, _ = fmt.Fprintln(stderr, "WARNING: revocation was not persisted. Run offline recover before restarting and revoke the HA token.")
		}
		return code
	}
	_, _ = fmt.Fprintf(stdout, "Revoked: removed=%d connections_closed=%d writes_already_handed_off=%d admitted_remaining=%d\n",
		res.Removed, res.ConnectionsClosed, res.WritesAlreadyHandedOff, res.AdmittedRemaining)
	if code == 3 {
		_, _ = fmt.Fprintf(stderr, "WARNING: %d write(s) were already handed off to HA before containment; verify physical heating state directly.\n", res.WritesAlreadyHandedOff)
	}
	return code
}

func runConfirmLimits(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var expectHex string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--expect-digest":
			if i+1 >= len(args) {
				return badUsage(stderr)
			}
			expectHex = args[i+1]
			i++
		default:
			return badUsage(stderr)
		}
	}
	view, err := broker.ControlGetConfirmLimits()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	digestHex := hex.EncodeToString(view.LimitsDigest[:])
	_, _ = fmt.Fprintf(stdout, "Installation FP: %s\nLimits digest:   %s\n", hex.EncodeToString(view.InstallationFP[:6]), digestHex)
	var readyIDs []string
	for _, d := range view.Devices {
		if d.Online && d.EffectiveRange != nil {
			readyIDs = append(readyIDs, d.DeviceID)
			_, _ = fmt.Fprintf(stdout, "  [READY]   %s (%s): configured [%s..%s step %s], effective [%s..%s step %s]\n",
				d.DeviceID, d.Entity, d.ConfiguredLimits.Min, d.ConfiguredLimits.Max, d.ConfiguredLimits.Step,
				d.EffectiveRange.Min, d.EffectiveRange.Max, d.EffectiveRange.Precision)
		} else {
			_, _ = fmt.Fprintf(stdout, "  [OFFLINE] %s (%s): excluded (remains write-blocked)\n", d.DeviceID, d.Entity)
		}
	}
	if len(readyIDs) == 0 {
		_, _ = fmt.Fprintln(stderr, "No online thermostats with verified ranges to confirm.")
		return 1
	}
	if expectHex != "" {
		var want storage.Digest
		if want.UnmarshalText([]byte(expectHex)) != nil || want != view.LimitsDigest {
			_, _ = fmt.Fprintln(stderr, "Limits digest mismatch; aborting confirmation.")
			return 1
		}
	} else {
		if !terminal.Is(stdin) || !terminal.Is(stdout) {
			_, _ = fmt.Fprintln(stderr, "confirm-limits requires a terminal on stdin and stdout or --expect-digest")
			return 1
		}
		_, _ = fmt.Fprintln(stderr, "Type CONFIRM to unlock writes for the READY thermostats above:")
		ans, err := bufio.NewReader(io.LimitReader(stdin, int64(len("CONFIRM\r\n")))).ReadString('\n')
		if err != nil || strings.TrimSpace(ans) != "CONFIRM" {
			_, _ = fmt.Fprintln(stderr, "Confirmation cancelled.")
			return 1
		}
	}
	n, err := broker.ControlPostConfirmLimits(broker.ConfirmLimitsRequest{
		LimitsDigest: view.LimitsDigest,
		Devices:      readyIDs,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "Confirmed thermostat limits for %d device(s).\n", n)
	return 0
}
