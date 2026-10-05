// Command vector is the single Vector binary: hook shim, daemon and admin CLI (§4.2).
// This file only dispatches subcommands; each subsystem registers its command in its own file.
package main

import (
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/samiol29/vector/internal/version"
)

// command is one `vector <name>` subcommand. args excludes the subcommand name itself.
type command struct {
	name, summary string
	run           func(args []string, stdout, stderr io.Writer) int
}

var commands = map[string]command{}

func register(c command) { commands[c.name] = c }

func init() {
	register(command{"version", "print the Vector version", func(_ []string, out, _ io.Writer) int {
		fmt.Fprintf(out, "vector %s\n", version.String())
		return 0
	}})
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: vector <command> [args]")
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(w, "  %-10s %s\n", n, commands[n].summary)
	}
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	if args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		usage(stdout)
		return 0
	}
	c, ok := commands[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "vector: unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
	return c.run(args[1:], stdout, stderr)
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
