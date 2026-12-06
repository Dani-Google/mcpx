package main

import (
	"flag"
	"fmt"
	"io"
)

// Exit codes for the top-level command line.
const (
	cliExitOK    = 0
	cliExitUsage = 2
)

const usageHeader = `mcpx is a security gateway for MCP servers, with a scanner for poisoned tools.

Usage:
  mcpx [gateway flags]          start the gateway (reads mcpx.yaml by default)
  mcpx <command> [arguments]

Commands:
  scan      check the MCP servers in your client configs for poisoned tools
  version   print the version and exit
  help      show this help

Run "mcpx scan -h" for the scanner flags.

Gateway flags:
`

// writeUsage prints the top-level usage: the subcommands, then the gateway
// flags registered on the default flag set.
func writeUsage(w io.Writer) {
	fmt.Fprint(w, usageHeader)
	out := flag.CommandLine.Output()
	flag.CommandLine.SetOutput(w)
	flag.PrintDefaults()
	flag.CommandLine.SetOutput(out)
}

// dispatchCommand handles a leading subcommand. The gateway keeps its
// flag-only interface, so a bare word as the first argument is a subcommand:
// scan, help or version. Any other bare word is an error, so a typo never
// starts the gateway. It reports whether it handled the arguments, and the
// exit code if so. An empty list or a first argument that starts with "-" is
// left to the gateway flag parser.
func dispatchCommand(args []string, stdout, stderr io.Writer, usage func(io.Writer)) (bool, int) {
	if len(args) == 0 || (len(args[0]) > 1 && args[0][0] == '-') {
		return false, 0
	}
	switch args[0] {
	case "scan":
		return true, runScan(args[1:], stdout, stderr)
	case "help":
		if len(args) == 2 && args[1] == "scan" {
			return true, runScan([]string{"-h"}, stdout, stderr)
		}
		usage(stdout)
		return true, cliExitOK
	case "version":
		fmt.Fprintln(stdout, versionString())
		return true, cliExitOK
	}
	fmt.Fprintf(stderr, "mcpx: unknown command %q\n\n", args[0])
	usage(stderr)
	return true, cliExitUsage
}

// rejectExtraArgs reports stray positional words left after the gateway flags
// were parsed (for example `mcpx -c x.yaml scna`), so they cannot start the
// gateway silently. It returns true when the caller should exit with status 2.
func rejectExtraArgs(rest []string, stderr io.Writer, usage func(io.Writer)) bool {
	if len(rest) == 0 {
		return false
	}
	fmt.Fprintf(stderr, "mcpx: unexpected argument %q\n\n", rest[0])
	usage(stderr)
	return true
}
