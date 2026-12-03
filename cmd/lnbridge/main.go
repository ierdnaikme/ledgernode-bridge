// Command lnbridge is Bridge: one binary, started without a shell.
//
//	lnbridge serve   front, the container's entrypoint; it never stops
//	lnbridge vault   the vault process, started by front only
//
// The terminal commands (spec/operations.md, section 4) are subcommands of the same binary.
package main

import (
	"fmt"
	"io"
	"os"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

func run(args []string, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "vault":
		return vaultMain(stderr)
	case "serve":
		return serveMain(stderr)
	default:
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "usage: lnbridge serve")
}
