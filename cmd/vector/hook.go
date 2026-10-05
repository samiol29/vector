package main

import (
	"io"
	"os"

	"github.com/samiol29/vector/internal/hookshim"
)

func init() {
	register(command{"hook", "Claude Code hook shim: vector hook <Event>", func(args []string, _, stderr io.Writer) int {
		event := ""
		if len(args) > 0 {
			event = args[0]
		}
		// Always exits 0 and prints at most one valid permission decision (§5.3).
		return hookshim.Run(hookshim.Options{Event: event, Stdin: os.Stdin, Stdout: os.Stdout, Stderr: stderr})
	}})
}
