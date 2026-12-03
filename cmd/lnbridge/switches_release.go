//go:build !fakebank

package main

import (
	"database/sql"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/commands"
	"github.com/ierdnaikme/ledgernode-bridge/internal/control"
	"github.com/ierdnaikme/ledgernode-bridge/internal/fetch"
	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/providers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
)

func mutant(string) bool { return false }

func testHandlers(*vaultproc.Server, *vaultproc.Life) {}

func controlDir() string { return control.DefaultDir }

func testCommand(string) bool { return false }

func addTestCommands(map[string]control.Command, commands.Env) {}

func listenAddrs() front.Addrs { return front.DefaultAddrs }

func dataRoot() vaultfs.Root { return vaultfs.Default }

// banks are the real providers, reached at their own addresses.
func banks(settings front.Settings) vaultproc.Banks {
	return func(db *sql.DB, now time.Time) (fetch.TransactionSource, fetch.GoCardlessSource, error) {
		return providers.Sources(db, providerConfig(settings))
	}
}

// providerConfig is how this build reaches the providers.
func providerConfig(settings front.Settings) providers.Config {
	return providers.Config{PhoneHost: settings.PhoneHost, GoCardlessSandbox: settings.GoCardlessSandbox}
}
