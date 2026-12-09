package main

import (
	"context"
	"io"
	"log"
	"os"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/adminweb"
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
	settings, settingsErr := front.SettingsFrom(os.Getenv)
	var admin *adminweb.Server
	if settingsErr == nil {
		admin, err = adminweb.New(adminweb.Config{
			Root:     dataRoot(),
			Settings: settings,
			Life:     life,
			Asker:    s,
			Log:      logger,
			// The status page reads front's status socket.
			ControlDir: controlDir(),
			Providers:  providerConfig(settings),
		})
		if err != nil {
			logger.Printf("admin server: %v", err)
			return 1
		}
		s.Handle(adminweb.KindAdmin, admin.Handle)
		s.Handle(link.KindBankCallback, admin.HandleCallback)
	}
	window := pairing.NewWindow(life, s, nil)
	s.Handle(pairing.KindComplete, window.Handle)
	env := commands.Env{Root: dataRoot(), Life: life, Pairing: window, PhoneHost: settings.PhoneHost,
		Container: front.NameFrom(os.Getenv), Providers: providerConfig(settings)}
	s.Handle(control.KindCommand, control.Handler(life, commandsOf(env), logger))
	challenges := vaultproc.NewChallenges(dataRoot(), life, logger)
	s.Handle(vaultproc.KindChallenge, challenges.Handle)
	run := vaultproc.NewRunner(vaultproc.SyncConfig{Root: dataRoot(), Banks: banks(settings), BridgeVersion: version.Bridge, Log: logger})
	syncs := vaultproc.NewSyncs(dataRoot(), life, challenges, run, s, logger)
	for _, k := range []string{vaultproc.KindSyncApprove, vaultproc.KindSyncGo, vaultproc.KindSyncDrop} {
		s.Handle(k, syncs.Handle)
	}
	testHandlers(s, life)
	serveErr := s.Serve(context.Background())
	if admin != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = admin.Shutdown(shutdownCtx)
		cancel()
	}
	if serveErr != nil {
		logger.Printf("link: %v", serveErr)
		return 1
	}
	return 0
}

// commandsOf are the terminal commands the vault process runs, by name.
func commandsOf(env commands.Env) map[string]control.Command {
	m := map[string]control.Command{
		"setup":            commands.Setup(env),
		"pair":             commands.Pair(env),
		"gocardless":       commands.GoCardless(env),
		"rotate":           commands.Rotate(env),
		"recovery-code":    commands.RecoveryCode(env),
		"reset-passphrase": commands.ResetPassphrase(env),
		"rollback":         commands.Rollback(env),
		"accept-copy":      commands.AcceptCopy(env),
		"reset":            commands.Reset(env),
	}
	addTestCommands(m, env)
	return m
}
