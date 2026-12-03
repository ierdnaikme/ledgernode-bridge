//go:build !fakebank

package main

import "github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"

func mutant(string) bool { return false }

func testHandlers(*vaultproc.Server, *vaultproc.Life) {}
