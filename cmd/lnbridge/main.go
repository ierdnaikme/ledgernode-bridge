// Command lnbridge is Bridge: one binary, started without a shell.
//
//	lnbridge serve       front, the container's entrypoint; it never stops
//	lnbridge vault       the vault process, started by front only
//	lnbridge <command>   a terminal command (spec/operations.md, section 4)
//
// Most terminal commands run in the vault process: the client passes the command over the control
// socket and serves its prompts from the terminal. The commands that need no key run in the client
// process itself.
package main

import (
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/ierdnaikme/ledgernode-bridge/internal/control"
	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
)

// vaultCommands run in the vault process, through the control socket.
var vaultCommands = map[string]bool{
	"setup": true, "pair": true, "gocardless": true, "recovery-code": true, "reset-passphrase": true,
	"rotate": true, "accept-copy": true, "rollback": true, "reset": true,
}

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

func run(args []string, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch name := args[0]; {
	case name == "vault":
		return vaultMain(stderr)
	case name == "serve":
		return serveMain(stderr)
	case name == "status":
		return statusMain(args, os.Stdout, stderr)
	case name == "revoke-phone":
		return revokePhoneMain(args, os.Stdout, stderr)
	case name == "backup":
		return backupMain(args, os.Stdout, stderr)
	case name == "healthcheck":
		return healthcheckMain(args, stderr)
	case vaultCommands[name] || testCommand(name):
		c := &control.Client{Dir: controlDir(), Stdin: os.Stdin, Stdout: os.Stdout, Stderr: stderr}
		return c.Run(args)
	default:
		usage(stderr)
		return 2
	}
}

// keylessCommands run in the client process itself, without a key.
var keylessCommands = []string{"status", "revoke-phone", "backup", "healthcheck"}

// commandNames lists the terminal commands an owner runs, sorted.
func commandNames() []string {
	names := slices.Concat(slices.Collect(maps.Keys(vaultCommands)), keylessCommands)
	slices.Sort(names)
	return names
}

func usage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "usage: lnbridge serve | lnbridge <command>, run as docker exec -it "+front.NameFrom(os.Getenv)+" lnbridge <command>")
	_, _ = fmt.Fprintln(w, "commands: "+strings.Join(commandNames(), " "))
}
