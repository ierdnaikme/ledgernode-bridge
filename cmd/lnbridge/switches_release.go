//go:build !fakebank

package main

import (
	"github.com/ierdnaikme/ledgernode-bridge/internal/commands"
	"github.com/ierdnaikme/ledgernode-bridge/internal/control"
	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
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

// banks has no providers in this build: they come with the admin pages that connect banks.
func banks() vaultproc.Banks { return nil }
