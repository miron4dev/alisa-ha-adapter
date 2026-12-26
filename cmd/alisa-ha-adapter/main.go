package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/miron4dev/alisa-ha-adapter/internal/app"
	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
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
		return "alisa-ha-adapter " + v + " (" + c + ")"
	}
	return "alisa-ha-adapter " + v
}

const usage = `Usage: alisa-ha-adapter [command]

  help, -h, --help    Show this help
  version, --version  Print the adapter version

  health                   Print private readiness JSON
  link                     Open pairing for ten minutes and print the code
  revoke                   Revoke the link and cancel pending pairing
  check --config <file>    Validate local inputs and read live HA metadata
  init --config <file>     Initialize empty storage offline
  recover --config <file>  Reset storage offline after confirmation
  serve --config <file>    Run HTTPS and private operator control
`

func main() {
	// Prevent stdlib net/http idle connection diagnostics from writing
	// unsolicited upstream bytes directly to stderr outside slog.
	log.SetOutput(io.Discard)
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithInput(args, os.Stdin, stdout, stderr)
}

func runWithInput(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		args = []string{"help"}
	}
	if len(args) == 1 {
		switch args[0] {
		case "help", "-h", "--help":
			fmt.Fprint(stdout, usage)
			return 0
		case "link":
			if err := app.Link(stdout); err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			return 0
		case "revoke":
			rep, code, err := app.RevokeWithReport()
			if err != nil {
				fmt.Fprintln(stderr, err)
				return code
			}
			if code == 3 {
				fmt.Fprintf(stderr, "WARNING: local link revoked, but %d handed-off and %d uncertain thermostat write(s) may still be in flight; verify Home Assistant heating state directly.\n",
					rep.HandedOff, rep.Uncertain)
			}
			return code
		case "health":
			ready, err := app.Health(stdout)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			if !ready {
				return 1
			}
			return 0
		case "version", "--version":
			fmt.Fprintln(stdout, buildVersion())
			return 0
		}
	}
	if len(args) == 3 && args[1] == "--config" && args[2] != "" &&
		(args[0] == "check" || args[0] == "init" || args[0] == "recover" || args[0] == "serve") {
		if args[0] == "serve" {
			signal.Ignore(syscall.SIGPIPE)
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			if err := app.Serve(ctx, args[2], stdout); err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			return 0
		}
		c, err := config.Load(args[2])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		var registry *device.Registry
		if c.UsesBroker() {
			registry, err = device.CompileLogical(c.Devices)
		} else {
			registry, err = device.Compile(c.Devices)
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		switch args[0] {
		case "check":
			if c.UsesBroker() {
				return checkBroker(c.Broker, registry, stdout, stderr)
			}
			return check(c.HomeAssistant, registry, stdout, stderr)
		case "recover":
			return recoverOffline(c, stdin, stdout, stderr)
		case "init":
			if err := storage.Init(c); err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			fmt.Fprintln(stdout, "Initialized unlinked storage.")
			return 0
		}
	}
	fmt.Fprintln(stderr, "Invalid command or arguments.")
	fmt.Fprint(stderr, usage)
	return 2
}

func recoverOffline(c *config.Config, stdin io.Reader, stdout, stderr io.Writer) int {
	fmt.Fprintln(stderr, "Reset installation and discard all grants, approvals and pending work? Type RECOVER to confirm.")
	answer, err := bufio.NewReader(io.LimitReader(stdin, int64(len("RECOVER\r\n")))).ReadString('\n')
	if err != nil || (answer != "RECOVER\n" && answer != "RECOVER\r\n") {
		fmt.Fprintln(stderr, "Recovery cancelled.")
		return 1
	}
	if err := storage.Recover(c); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, "Verified fresh unlinked storage. Link again before use.")
	return 0
}
