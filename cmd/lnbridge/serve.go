package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/adminweb"
	"github.com/ierdnaikme/ledgernode-bridge/internal/control"
	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/jobs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/limits"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
	"github.com/ierdnaikme/ledgernode-bridge/internal/version"
)

// helloTimeout bounds the start check: a vault process that doesn't answer is broken.
const helloTimeout = 10 * time.Second

func serveMain(stderr io.Writer) int {
	logger := log.New(stderr, "front: ", 0)
	settings, err := front.SettingsFrom(os.Getenv)
	if err != nil {
		logger.Printf("%v", err)
		return 1
	}
	exe, err := os.Executable()
	if err != nil {
		logger.Printf("can't find this program: %v", err)
		return 1
	}
	if programReadable(exe) {
		logger.Printf("warning: %s can be read by this user, so the vault process is protected by its own call alone; the image installs it with mode 0111", exe)
	}
	// Start one vault process before serving anything, so a program that can't run as the vault
	// process stops the container at once rather than at the first sync. It holds no secret.
	if err := checkVault(exe, nil); err != nil {
		logger.Printf("the vault process doesn't start: %v", err)
		return 1
	}
	root := dataRoot()
	// Delete any generation a kill behind a pointer flip left, before serving anything: a removed
	// secret opens it (spec/storage.md, section 5). It needs no key. When it fails, front starts
	// anyway; the generation left on disk makes status say a rotation is owed.
	if err := vault.Start(root); err != nil {
		logger.Printf("can't delete a superseded vault generation: %v", err)
	}
	lim := limits.New(nil)
	sv := vaultproc.NewSupervisor(vaultproc.ProgramStarter(exe, nil), logger)
	sv.OnRequest = lim.OnVaultRequest
	store, err := jobs.Open(root.JobsDir(), time.Now())
	if err != nil {
		logger.Printf("%v", err)
		return 1
	}
	syncs := &front.Syncs{Vault: sv, Jobs: store, Log: logger, Kill: sv.Stop}
	pairs := &front.Pairing{Vault: sv, Failures: lim.Pairing, Log: logger}
	sv.OnMessage = func(m link.Message) {
		if m.File != nil {
			_ = m.File.Close()
		}
		if !syncs.OnJob(m) && !lim.OnVaultMessage(m) && !pairs.OnMessage(m) {
			logger.Printf("the vault process sent %q, which front doesn't know", m.Kind)
		}
	}
	sv.OnExit = func(err error) {
		lim.AdminProcessEnded()
		syncs.VaultEnded()
		pairs.VaultEnded()
		if err != nil {
			logger.Printf("the vault process ended: %v", err)
			return
		}
		logger.Printf("the vault process ended")
	}
	auth := front.NewAuth(root, logger)
	routes := front.Routes()
	front.SetBefore(routes, http.MethodPost, "/v1/pair/complete", pairs.Before)
	front.SetHandler(routes, http.MethodPost, "/v1/pair/complete", pairs.Handler())
	front.SetHandler(routes, http.MethodGet, "/v1/sync/challenge", front.ChallengeHandler(sv, logger))
	front.SetHandler(routes, http.MethodPost, "/v1/sync", syncs.Post())
	front.SetHandler(routes, http.MethodGet, "/v1/sync/{job_id}", syncs.Status())
	box := &front.Outbox{Root: root, Log: logger}
	front.SetHandler(routes, http.MethodGet, "/v1/outbox", box.Manifest())
	front.SetHandler(routes, http.MethodGet, "/v1/outbox/{export_id}", box.Download())
	statements := &front.Statements{Root: root, Log: logger}
	front.SetHandler(routes, http.MethodPost, "/v1/outbox/{export_id}/ack", statements.Handler(false))
	front.SetHandler(routes, http.MethodPost, "/v1/outbox/{export_id}/reject", statements.Handler(true))
	callbacks := &front.Callbacks{Vault: sv, Log: logger, Plant: mutant("log-callback-state")}
	front.SetHandler(routes, http.MethodGet, "/eb/callback", callbacks.Handler(link.CallbackEnableBanking))
	front.SetHandler(routes, http.MethodGet, "/gc/callback/{state}", callbacks.Handler(link.CallbackGoCardless))
	traffic := front.NewTraffic(nil)
	f := &front.Front{
		Settings: settings,
		Phone:    front.PhoneHandler(settings, routes, lim.PhoneGate(auth.TokenKey), auth),
		Admin:    handOverAdmin(sv, lim),
		SetUp:    root.HasVault,
		Traffic:  traffic,
		Log:      logger,
	}
	lns, err := f.Listen(listenAddrs())
	if err != nil {
		logger.Printf("%v", err)
		return 1
	}
	ln, err := control.Listen(controlDir())
	if err != nil {
		for _, l := range lns {
			_ = l.Close()
		}
		logger.Printf("%v", err)
		return 1
	}
	statusLn, err := control.ListenStatus(controlDir())
	if err != nil {
		_ = ln.Close()
		for _, l := range lns {
			_ = l.Close()
		}
		logger.Printf("%v", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	var wg sync.WaitGroup
	wg.Go(func() { control.Serve(ctx, ln, handOver(sv), logger) })
	wg.Go(func() {
		control.ServeStatus(ctx, statusLn, func() control.FrontStatus {
			snap := traffic.Snapshot()
			var out control.FrontStatus
			if !snap.Phone.IsZero() {
				t := snap.Phone
				out.Phone = &t
			}
			if !snap.Admin.IsZero() {
				t := snap.Admin
				out.Admin = &t
			}
			return out
		}, logger)
	})
	wg.Go(func() {
		if err := f.Serve(ctx, lns); err != nil {
			logger.Printf("%v", err)
			stop()
		}
	})
	for _, p := range []front.Port{front.PhonePort, front.AdminPort, front.AdminLoopbackPort} {
		if a := f.Addr(p); a != nil {
			logger.Printf("port %d listens on %s", p, a)
		}
	}
	logger.Printf("ready, version %s, profile %s", version.Bridge, settings.Profile)
	<-ctx.Done()
	logger.Printf("stopping")
	wg.Wait()
	callbacks.Wait()
	sv.Stop()
	return 0
}

// handOverAdmin passes an admin connection, unread, to the vault process, within the limits on
// connections held at once and on processes started for the page.
func handOverAdmin(sv *vaultproc.Supervisor, lim *limits.Limits) front.AdminHandover {
	return func(ctx context.Context, conn *os.File, port front.Port) error {
		if err := lim.AdmitAdmin(!sv.Running()); err != nil {
			return err
		}
		m, err := sv.Call(ctx, link.Message{Kind: adminweb.KindAdmin, Body: []byte(strconv.Itoa(int(port))), File: conn}, true)
		if err == nil && m.Kind != adminweb.KindAdmin {
			err = fmt.Errorf("the vault process answered %q: %s", m.Kind, m.Body)
		}
		if err != nil {
			lim.AdminUndo()
		}
		return err
	}
}

// handOver passes a terminal command's connection, unread, to the vault process, starting one if none
// runs.
func handOver(sv *vaultproc.Supervisor) control.Handover {
	return func(ctx context.Context, conn *os.File) error {
		m, err := sv.Call(ctx, link.Message{Kind: control.KindCommand, File: conn}, true)
		if err != nil {
			return err
		}
		if m.Kind != control.KindCommand {
			return fmt.Errorf("the vault process answered %q: %s", m.Kind, m.Body)
		}
		return nil
	}
}

// checkVault starts a vault process, checks that it answers with this build's version, and waits for
// it to end: having no work, it asks to exit at once.
func checkVault(exe string, env []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), helloTimeout)
	defer cancel()
	ended := make(chan error, 1)
	sv := vaultproc.NewSupervisor(vaultproc.ProgramStarter(exe, env), nil)
	sv.OnExit = func(err error) { ended <- err }
	err := hello(ctx, sv)
	if err != nil {
		sv.Stop()
		return err
	}
	select {
	case err = <-ended:
	case <-ctx.Done():
		sv.Stop()
		return errors.New("the vault process did not end")
	}
	if err != nil {
		return fmt.Errorf("vault process: %w", err)
	}
	return nil
}

func hello(ctx context.Context, sv *vaultproc.Supervisor) error {
	m, err := sv.Call(ctx, link.Message{Kind: vaultproc.KindHello}, true)
	if err != nil {
		return err
	}
	if m.Kind != vaultproc.KindHello {
		return fmt.Errorf("answered %q to hello", m.Kind)
	}
	if string(m.Body) != version.Bridge {
		return fmt.Errorf("vault process is version %q, front %q", m.Body, version.Bridge)
	}
	return nil
}
