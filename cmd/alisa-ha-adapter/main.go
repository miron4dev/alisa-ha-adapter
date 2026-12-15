package main

import (
	"fmt"
	"io"
	"os"
)

const usage = `Usage: alisa-ha-adapter [command]

  help, -h, --help    Show this help
  version, --version  Print the adapter version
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
	fmt.Fprintln(stderr, "Invalid command or arguments.")
	fmt.Fprint(stderr, usage)
	return 2
}
