package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/control"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
	"github.com/ierdnaikme/ledgernode-bridge/internal/version"
)

// helloTimeout bounds the start check: a vault process that doesn't answer is broken.
const helloTimeout = 10 * time.Second

func serveMain(stderr io.Writer) int {
	logger := log.New(stderr, "front: ", 0)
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
	sv := vaultproc.NewSupervisor(vaultproc.ProgramStarter(exe, nil), logger)
	sv.OnExit = func(err error) {
		if err != nil {
			logger.Printf("the vault process ended: %v", err)
			return
		}
		logger.Printf("the vault process ended")
	}
	ln, err := control.Listen(controlDir())
	if err != nil {
		logger.Printf("%v", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	served := make(chan struct{})
	go func() {
		defer close(served)
		control.Serve(ctx, ln, handOver(sv), logger)
	}()
	logger.Printf("ready, version %s", version.Bridge)
	<-ctx.Done()
	logger.Printf("stopping")
	<-served
	sv.Stop()
	return 0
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
