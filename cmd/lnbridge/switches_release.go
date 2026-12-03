//go:build !fakebank

package main

import "github.com/ierdnaikme/ledgernode-bridge/internal/link"

func mutant(string) bool { return false }

func testMessage(link.Message) (link.Message, bool) { return link.Message{}, false }
