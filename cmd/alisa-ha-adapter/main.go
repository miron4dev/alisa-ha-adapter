package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/app"
	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

const usage = `Usage: alisa-ha-adapter [command]

  help, -h, --help    Show this help
  version, --version  Print the adapter version

  health                   Print private readiness JSON
  check --config <file>    Validate local inputs and read live HA metadata
  init --config <file>     Initialize empty storage offline
  recover --config <file>  Reset storage offline after confirmation
  serve --config <file>    Verify local inputs and storage (server pending)
`

func main() {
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
			fmt.Fprintln(stdout, "alisa-ha-adapter dev")
			return 0
		}
	}
	if len(args) == 3 && args[1] == "--config" && args[2] != "" &&
		(args[0] == "check" || args[0] == "init" || args[0] == "recover" || args[0] == "serve") {
		c, err := config.Load(args[2])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		registry, err := device.Compile(c.Devices)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		switch args[0] {
		case "check":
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
		store, err := storage.Open(c)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		defer store.Close()
		// Until server integration, complete the local lifecycle with no workers.
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		if err := store.Shutdown(ctx); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintln(stderr, "Local configuration passed. HTTPS serving is not implemented yet.")
		return 1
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
