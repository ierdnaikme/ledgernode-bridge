//go:build fakebank

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

// End-to-end `accept-copy`, `rollback`, and `reset` through `serve` and a pseudo-terminal.
func TestServeAcceptCopyAndReset(t *testing.T) {
	t.Parallel()
	env, log := startServe(t, lightArgon2Env)
	root := vaultfs.Root{Data: envValue(env, "LNB_TEST_DATA"), Identity: envValue(env, "LNB_TEST_IDENTITY")}

	pass := setupThroughTerminal(t, env)
	log.waitFor(t, "the vault process ended", 1)

	// Simulate a torn copy: remove checksums and write an open mark on /data only.
	p, err := root.ReadPointer()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(root.ChecksumsPath(p.Current)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root.OpenMarkDataPath(), []byte("orphaned-open-mark"), vaultfs.FileMode); err != nil {
		t.Fatal(err)
	}

	// Wrong confirmation changes nothing.
	term := client(t, env, "accept-copy")
	term.Expect(string(p.Current))
	term.Expect("Type ACCEPT to continue: $")
	term.Type("no\r")
	term.Expect("Nothing changed")
	if status := term.Wait(); status != 1 {
		t.Fatalf("accept-copy declined: status %d", status)
	}

	// Correct confirmation + passphrase accepts the copy and writes checksums.
	term = client(t, env, "accept-copy")
	term.Expect("Type ACCEPT to continue: $")
	term.Type("ACCEPT\r")
	term.Expect("Passphrase: $")
	term.Type(pass + "\r")
	term.Expect("Accepted generation " + string(p.Current))
	if status := term.Wait(); status != 0 {
		t.Fatalf("accept-copy: status %d, out %q", status, term.Output())
	}
	s, err := vault.Open(t.Context(), root, vault.Passphrase([]byte(pass)), time.Now())
	if err != nil {
		t.Fatalf("open after accept-copy: %v", err)
	}
	_ = s.Close()

	// `reset`: wrong confirmation changes nothing; RESET deletes everything inside /data and /identity.
	term = client(t, env, "reset")
	term.Expect("Type RESET to delete everything: $")
	term.Type("nope\r")
	term.Expect("Nothing changed")
	if status := term.Wait(); status != 1 {
		t.Fatalf("reset declined: status %d", status)
	}
	if !root.HasVault() {
		t.Fatal("declined reset deleted vault")
	}

	term = client(t, env, "reset")
	term.Expect("Type RESET to delete everything: $")
	term.Type("RESET\r")
	term.Expect("Bridge has been reset")
	if status := term.Wait(); status != 0 {
		t.Fatalf("reset: status %d, out %q", status, term.Output())
	}
	if root.HasVault() {
		t.Fatal("vault still exists after reset")
	}
	for _, dir := range []string{root.Data, root.Identity} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("root dir %s missing after reset: %v", dir, err)
		}
		if len(entries) != 0 {
			names := make([]string, len(entries))
			for i, e := range entries {
				names[i] = filepath.Join(dir, e.Name())
			}
			t.Fatalf("leftover entries after reset: %v", names)
		}
	}
	code, out, _ := runLocal(t, env, "status")
	if code != 0 || !strings.Contains(out, "Vault: not set up") {
		t.Fatalf("status after reset: code=%d out=%q", code, out)
	}
}

// A kill behind a rotation's flip leaves the old generation on disk. The next `serve` deletes it
// before it serves anything (spec/storage.md, section 5), without opening the vault.
func TestServeStartDeletesSupersededGeneration(t *testing.T) {
	t.Parallel()
	env := serveEnv(t, lightArgon2Env)
	root := vaultfs.Root{Data: envValue(env, "LNB_TEST_DATA"), Identity: envValue(env, "LNB_TEST_IDENTITY")}
	log, stop := runServe(t, env)
	setupThroughTerminal(t, env)
	log.waitFor(t, "the vault process ended", 1)
	stop()

	p, err := root.ReadPointer()
	if err != nil {
		t.Fatal(err)
	}
	// What a kill behind a flip leaves: a whole generation the pointer no longer names.
	stray := vaultfs.NewGeneration()
	if err := os.CopyFS(root.GenerationDir(stray), os.DirFS(root.GenerationDir(p.Current))); err != nil {
		t.Fatal(err)
	}
	// Control: the stray generation is there, and a rotation is owed on disk.
	if owed, err := vault.RotationOwedOnDisk(root); err != nil || !owed {
		t.Fatalf("control: owed %v, %v", owed, err)
	}

	runServe(t, env)
	gens, err := root.Generations()
	if err != nil {
		t.Fatal(err)
	}
	if len(gens) != 1 || gens[0] != p.Current {
		t.Fatalf("generations after serve started: %v, want only %s", gens, p.Current)
	}
}
