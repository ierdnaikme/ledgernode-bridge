package main

import (
	"errors"
	"io"
	"log"

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/version"
)

// vaultMain is the vault process. It protects its memory before it reads a message, so before it
// reads or makes any secret, and ends when front asks or the link closes.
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
	for {
		m, err := l.Receive()
		if errors.Is(err, io.EOF) {
			return 0
		}
		if err != nil {
			logger.Printf("link: %v", err)
			return 1
		}
		if m.File != nil {
			// No message takes a file yet.
			_ = m.File.Close()
		}
		var answer link.Message
		switch m.Kind {
		case kindExit:
			return 0
		case kindHello:
			answer = link.Message{Kind: kindHello, ID: m.ID, Body: []byte(version.Bridge)}
		default:
			var ok bool
			if answer, ok = testMessage(m); !ok {
				answer = link.Message{Kind: kindError, ID: m.ID, Body: []byte("unknown message")}
			}
		}
		if err := l.Send(answer); err != nil {
			logger.Printf("link: %v", err)
			return 1
		}
	}
}
