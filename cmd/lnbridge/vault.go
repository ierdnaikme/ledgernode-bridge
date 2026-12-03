package main

import (
	"context"
	"io"
	"log"

	"github.com/ierdnaikme/ledgernode-bridge/internal/control"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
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
	s.Handle(control.KindCommand, control.Handler(life, commands(), logger))
	challenges := vaultproc.NewChallenges(dataRoot(), life, logger)
	s.Handle(vaultproc.KindChallenge, challenges.Handle)
	syncs := vaultproc.NewSyncs(dataRoot(), life, challenges, runSync(logger), s, logger)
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

// commands are the terminal commands the vault process runs, by name.
func commands() map[string]control.Command {
	m := map[string]control.Command{}
	addTestCommands(m)
	return m
}

// runSync runs an approved sync job.
func runSync(logger *log.Logger) vaultproc.Runner {
	return func(context.Context, vaultproc.Job) vaultproc.Result {
		logger.Printf("sync: running a job is not built yet")
		return vaultproc.Result{State: api.Failed, Class: api.Internal}
	}
}
