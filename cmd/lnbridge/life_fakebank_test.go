//go:build fakebank

package main

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
)

func testWork(kind string, d time.Duration) []byte {
	return binary.BigEndian.AppendUint64([]byte(kind), uint64(d)) //nolint:gosec // a positive duration
}

// With real processes: a token polling for challenges reaches a new process once the work of the
// one it polled has ended (control: during the work the same process answers).
func TestRealVaultProcessEndsAfterWork(t *testing.T) {
	t.Parallel()
	exe, env := self(t)
	sv := vaultproc.NewSupervisor(vaultproc.ProgramStarter(exe, env), nil)
	t.Cleanup(sv.Stop)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	ask := func(kind string, body []byte) link.Message {
		t.Helper()
		m, err := sv.Call(ctx, link.Message{Kind: kind, Body: body}, true)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		return m
	}
	first := ask(kindTestChallenge, nil)
	if m := ask(kindTestWork, testWork("command", 400*time.Millisecond)); m.Kind != kindTestWork {
		t.Fatalf("work: %q %q", m.Kind, m.Body)
	}
	// A second command is refused with its reason.
	if m := ask(kindTestWork, testWork("command", time.Second)); m.Kind != vaultproc.KindError ||
		string(m.Body) != "another command is running: command" {
		t.Fatalf("second command: %q %q", m.Kind, m.Body)
	}
	for range 3 {
		if m := ask(kindTestChallenge, nil); string(m.Body) != string(first.Body) {
			t.Fatal("the challenge changed during the work")
		}
	}
	if sv.Starts() != 1 {
		t.Fatalf("%d processes during the work", sv.Starts())
	}
	deadline := time.Now().Add(10 * time.Second)
	for sv.Running() {
		if time.Now().After(deadline) {
			t.Fatal("the process outlived its work")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if m := ask(kindTestChallenge, nil); string(m.Body) == string(first.Body) || sv.Starts() != 2 {
		t.Fatalf("after the work: same challenge or %d starts", sv.Starts())
	}
}
