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

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/version"
)

// Message kinds between front and the vault process.
const (
	kindHello = "hello" // front asks; the vault process answers with its version
	kindExit  = "exit"  // front asks the vault process to end now
	kindError = "error" // the vault process refuses a message; the body says why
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
	logger.Printf("ready, version %s", version.Bridge)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	<-ctx.Done()
	logger.Printf("stopping")
	return 0
}

// checkVault starts a vault process, checks that it answers with this build's version, and ends it.
func checkVault(exe string, env []string) error {
	c, err := link.Start(exe, []string{"vault"}, env)
	if err != nil {
		return err
	}
	answer := make(chan error, 1)
	go func() {
		answer <- hello(c.Link)
	}()
	select {
	case err = <-answer:
	case <-time.After(helloTimeout):
		err = errors.New("no answer")
	}
	if err != nil {
		_ = c.Kill()
		_ = c.Wait()
		return err
	}
	if err := c.Send(link.Message{Kind: kindExit}); err != nil {
		_ = c.Kill()
		_ = c.Wait()
		return err
	}
	if err := c.Wait(); err != nil {
		return fmt.Errorf("vault process: %w", err)
	}
	return nil
}

func hello(l *link.Link) error {
	if err := l.Send(link.Message{Kind: kindHello, ID: 1}); err != nil {
		return err
	}
	m, err := l.Receive()
	if err != nil {
		return err
	}
	if m.File != nil {
		_ = m.File.Close()
	}
	if m.Kind != kindHello || m.ID != 1 {
		return fmt.Errorf("answered %q to hello", m.Kind)
	}
	if string(m.Body) != version.Bridge {
		return fmt.Errorf("vault process is version %q, front %q", m.Body, version.Bridge)
	}
	return nil
}
