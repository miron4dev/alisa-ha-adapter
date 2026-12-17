package main

import (
	"fmt"
	"io"
	"os"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

const usage = `Usage: alisa-ha-adapter [command]

  help, -h, --help    Show this help
  version, --version  Print the adapter version

  check --config <file>  Validate local inputs and read live HA metadata
  init --config <file>   Initialize empty storage offline
  serve --config <file>  Verify local inputs and storage (server pending)
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		args = []string{"help"}
	}
	if len(args) == 1 {
		switch args[0] {
		case "help", "-h", "--help":
			fmt.Fprint(stdout, usage)
			return 0
		case "version", "--version":
			fmt.Fprintln(stdout, "alisa-ha-adapter dev")
			return 0
		}
	}
	if len(args) == 3 && (args[0] == "check" || args[0] == "init" || args[0] == "serve") && args[1] == "--config" && args[2] != "" {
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
		fmt.Fprintln(stderr, "Local configuration passed. HTTPS serving is not implemented yet.")
		return 1
	}
	fmt.Fprintln(stderr, "Invalid command or arguments.")
	fmt.Fprint(stderr, usage)
	return 2
}
