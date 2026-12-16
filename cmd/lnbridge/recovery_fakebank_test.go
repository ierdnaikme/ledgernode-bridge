//go:build fakebank

package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"regexp"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

var recoveryCodeRE = regexp.MustCompile(`\n    (lnbrc1-[0-9a-z-]+)\r?\n`)

func TestServeRecoveryCodeAndResetPassphrase(t *testing.T) {
	t.Parallel()
	env, log := startServe(t, lightArgon2Env)
	root := vaultfs.Root{Data: envValue(env, "LNB_TEST_DATA"), Identity: envValue(env, "LNB_TEST_IDENTITY")}

	pass1 := setupThroughTerminal(t, env)
	log.waitFor(t, "the vault process ended", 1)

	// Ctrl-C before Enter cancels recovery-code creation.
	term := client(t, env, "recovery-code")
	term.Expect("Passphrase: $")
	term.Type(pass1 + "\r")
	term.Expect("Press Enter to activate it")
	term.Type("\x03")
	if status := term.Wait(); status != 130 {
		t.Fatalf("recovery-code cancel: status %d", status)
	}
	g0, _, err := gate.Current(root)
	if err != nil {
		t.Fatal(err)
	}
	if g0.Epoch != 1 {
		t.Fatalf("cancelled recovery-code changed epoch to %d", g0.Epoch)
	}

	// Make first recovery code.
	term = client(t, env, "recovery-code")
	term.Expect("Passphrase: $")
	term.Type(pass1 + "\r")
	term.Expect("Press Enter to activate it")
	m1 := recoveryCodeRE.FindStringSubmatch(term.Output())
	if m1 == nil {
		t.Fatalf("no recovery code shown: %q", term.Output())
	}
	code1 := m1[1]
	term.Type("\r")
	term.Expect("The recovery code is active")
	if status := term.Wait(); status != 0 {
		t.Fatalf("recovery-code 1: status %d, out %q", status, term.Output())
	}

	// code1 opens the vault.
	s, err := vault.Open(t.Context(), root, vault.Credential{Kind: unlock.KindRecovery, Secret: []byte(code1)}, time.Now())
	if err != nil {
		t.Fatalf("code1 did not open vault: %v", err)
	}
	_ = s.Close()

	// Replace with code2: code1 fails afterwards, code2 works.
	term = client(t, env, "recovery-code")
	term.Expect("Passphrase: $")
	term.Type(pass1 + "\r")
	term.Expect("Press Enter to activate it")
	m2 := recoveryCodeRE.FindStringSubmatch(term.Output())
	if m2 == nil {
		t.Fatalf("no second recovery code shown: %q", term.Output())
	}
	code2 := m2[1]
	term.Type("\r")
	term.Expect("The recovery code is active")
	if status := term.Wait(); status != 0 {
		t.Fatalf("recovery-code 2: status %d, out %q", status, term.Output())
	}

	if _, err := vault.Open(t.Context(), root, vault.Credential{Kind: unlock.KindRecovery, Secret: []byte(code1)}, time.Now()); !errors.Is(err, vault.ErrWrongCredential) {
		t.Fatalf("old code1 after flip: got %v, want ErrWrongCredential", err)
	}
	s, err = vault.Open(t.Context(), root, vault.Credential{Kind: unlock.KindRecovery, Secret: []byte(code2)}, time.Now())
	if err != nil {
		t.Fatalf("new code2 after flip: %v", err)
	}
	_ = s.Close()

	// Reset passphrase using the old passphrase (chosen new passphrase, new salt, new epoch).
	gBefore, _, err := gate.Current(root)
	if err != nil {
		t.Fatal(err)
	}
	const pass2 = "chosen-passphrase-for-bridge-testing-2026"
	term = client(t, env, "reset-passphrase")
	term.Expect("Current passphrase or recovery code: $")
	term.Type(pass1 + "\r")
	term.Expect("New passphrase")
	term.Type(pass2 + "\r")
	term.Expect("Confirm new passphrase: $")
	term.Type(pass2 + "\r")
	term.Expect("The passphrase is changed")
	if status := term.Wait(); status != 0 {
		t.Fatalf("reset-passphrase with old pass: status %d, out %q", status, term.Output())
	}
	gAfter, _, err := gate.Current(root)
	if err != nil {
		t.Fatal(err)
	}
	if gAfter.Epoch <= gBefore.Epoch {
		t.Fatalf("epoch did not advance: %d -> %d", gBefore.Epoch, gAfter.Epoch)
	}
	if bytes.Equal(gAfter.SlotOf(unlock.KindPassphrase).Argon2.Salt, gBefore.SlotOf(unlock.KindPassphrase).Argon2.Salt) {
		t.Fatal("reset-passphrase reused the old salt")
	}
	if _, err := vault.Open(t.Context(), root, vault.Passphrase([]byte(pass1)), time.Now()); !errors.Is(err, vault.ErrWrongCredential) {
		t.Fatalf("old pass1 still opened vault: %v", err)
	}

	// Reset passphrase using code2 (generated new passphrase).
	term = client(t, env, "reset-passphrase")
	term.Expect("Current passphrase or recovery code: $")
	term.Type(code2 + "\r")
	term.Expect("New passphrase")
	term.Type("\r") // generate one
	term.Expect("confirm you saved it: $")
	mp := generatedPassphrase.FindStringSubmatch(term.Output())
	if mp == nil {
		t.Fatalf("no generated passphrase shown: %q", term.Output())
	}
	pass3 := mp[1]
	term.Type(pass3 + "\r")
	term.Expect("The passphrase is changed")
	if status := term.Wait(); status != 0 {
		t.Fatalf("reset-passphrase with recovery code: status %d, out %q", status, term.Output())
	}
	if _, err := vault.Open(t.Context(), root, vault.Passphrase([]byte(pass2)), time.Now()); !errors.Is(err, vault.ErrWrongCredential) {
		t.Fatalf("old pass2 still opened vault: %v", err)
	}
	s, err = vault.Open(t.Context(), root, vault.Passphrase([]byte(pass3)), time.Now())
	if err != nil {
		t.Fatalf("new pass3 did not open vault: %v", err)
	}
	_ = s.Close()

	// Remove the recovery code.
	term = client(t, env, "recovery-code", "--remove")
	term.Expect("Passphrase: $")
	term.Type(pass3 + "\r")
	term.Expect("The recovery code is removed")
	if status := term.Wait(); status != 0 {
		t.Fatalf("recovery-code --remove: status %d, out %q", status, term.Output())
	}
	if _, err := vault.Open(t.Context(), root, vault.Credential{Kind: unlock.KindRecovery, Secret: []byte(code2)}, time.Now()); !errors.Is(err, vault.ErrWrongCredential) {
		t.Fatalf("removed code2 still opened vault: %v", err)
	}
}

// A crash before the pointer flip during recovery-code replacement leaves the old code working and
// the new code not working.
func TestRecoveryCodeCrashBeforeFlipKeepsOldCode(t *testing.T) {
	lightArgon2.Do(vault.LightArgon2ForTests)
	root := vaultfs.Root{Data: t.TempDir(), Identity: t.TempDir()}
	const pass = "correct-horse-battery-staple-99"
	if _, err := vault.Setup(t.Context(), root, []byte(pass), time.Now()); err != nil {
		t.Fatal(err)
	}
	key1 := make([]byte, 32)
	_, _ = rand.Read(key1)
	code1 := unlock.RecoveryText(key1)

	s, err := vault.Open(t.Context(), root, vault.Passphrase([]byte(pass)), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Rotate(t.Context(), vault.Change{RecoveryKey: key1}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate a crash right before the pointer rename while replacing with key2.
	key2 := make([]byte, 32)
	_, _ = rand.Read(key2)
	code2 := unlock.RecoveryText(key2)

	s, err = vault.Open(t.Context(), root, vault.Passphrase([]byte(pass)), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	restore := durable.SetHooks(durable.Hooks{
		Point: func(point string) error {
			if point == "pointer.synced" {
				return durable.ErrCrash
			}
			return nil
		},
	})
	rotErr := s.Rotate(t.Context(), vault.Change{RecoveryKey: key2}, time.Now())
	restore()
	if !durable.IsCrash(rotErr) {
		t.Fatalf("expected crash fault at pointer.synced, got %v", rotErr)
	}

	// Old code1 still opens the vault; new code2 does not.
	s2, err := vault.Open(t.Context(), root, vault.Credential{Kind: unlock.KindRecovery, Secret: []byte(code1)}, time.Now())
	if err != nil {
		t.Fatalf("old code1 after pre-flip crash: %v", err)
	}
	_ = s2.Close()

	if _, err := vault.Open(t.Context(), root, vault.Credential{Kind: unlock.KindRecovery, Secret: []byte(code2)}, time.Now()); !errors.Is(err, vault.ErrWrongCredential) {
		t.Fatalf("new code2 after pre-flip crash: got %v, want ErrWrongCredential", err)
	}
}
