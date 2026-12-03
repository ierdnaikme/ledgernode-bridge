package main

import (
	"context"
	"io"
	"log"
	"os"

	"github.com/ierdnaikme/ledgernode-bridge/internal/commands"
	"github.com/ierdnaikme/ledgernode-bridge/internal/control"
	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/pairing"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
	"github.com/ierdnaikme/ledgernode-bridge/internal/version"
)

// vaultMain is the vault process. It protects its memory before it reads a message, so before it
// reads or makes any secret, and ends when its work has ended and front lets it go, or when the link
// closes.
func vaultMain(stderr io.Writer) int {
	logger := log.New(stderr, "vault: ", 0)
	if err := harden(!mutant("vault-dumpable")); err != nil {
		logger.Printf("can't protect this process: %v", err)
		return 1
	}
	l, err := link.Inherited()
	if err != nil {
		logger.Printf("%v (lnbridge vault is started by lnbridge serve)", err)
		return 2
	}
	defer func() { _ = l.Close() }()
	life := vaultproc.NewLife(vaultproc.DefaultLimits(), nil)
	vault.BeforeRotate = life.BeforeRotate
	s := vaultproc.NewServer(l, life, version.Bridge, logger)
	window := pairing.NewWindow(life, s, nil)
	s.Handle(pairing.KindComplete, window.Handle)
	env := commands.Env{Root: dataRoot(), Life: life, Pairing: window, PhoneHost: phoneHost()}
	s.Handle(control.KindCommand, control.Handler(life, commandsOf(env), logger))
	challenges := vaultproc.NewChallenges(dataRoot(), life, logger)
	s.Handle(vaultproc.KindChallenge, challenges.Handle)
	run := vaultproc.NewRunner(vaultproc.SyncConfig{Root: dataRoot(), Banks: banks(), BridgeVersion: version.Bridge, Log: logger})
	syncs := vaultproc.NewSyncs(dataRoot(), life, challenges, run, s, logger)
	for _, k := range []string{vaultproc.KindSyncApprove, vaultproc.KindSyncGo, vaultproc.KindSyncDrop} {
		s.Handle(k, syncs.Handle)
	}
	testHandlers(s, life)
	if err := s.Serve(context.Background()); err != nil {
		logger.Printf("link: %v", err)
		return 1
	}
	return 0
}

// phoneHost is the phone API's name from front's settings, which the vault process inherits; empty
// when they are not valid (front refuses to start then).
func phoneHost() string {
	s, err := front.SettingsFrom(os.Getenv)
	if err != nil {
		return ""
	}
	return s.PhoneHost
}

// commandsOf are the terminal commands the vault process runs, by name.
func commandsOf(env commands.Env) map[string]control.Command {
	m := map[string]control.Command{
		"setup": commands.Setup(env),
		"pair":  commands.Pair(env),
	}
	addTestCommands(m)
	return m
}
