package vault

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/sqlcipher"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

// pairedVault makes a vault with a test pairing and returns it closed.
func pairedVault(t *testing.T) (vaultfs.Root, Credential) {
	t.Helper()
	root := setup(t)
	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	recipient, cred := pairTestPhone(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return root, device(recipient, cred)
}

// openWithGate opens a generation's database with a credential and a gate, as someone holding an
// old secret and an old copy of the gate would.
func openWithGate(t *testing.T, g *gate.Gate, cred Credential, dbPath string) error {
	t.Helper()
	rootKey, _, err := openRoot(g, cred)
	if err != nil {
		return err
	}
	key := deriveStorageKey(rootKey, g)
	db, err := sqlcipher.Open(context.Background(), dbPath, key)
	if err != nil {
		return err
	}
	return db.Close()
}

func TestRemovedDeviceSlotOpensNothingNew(t *testing.T) {
	root, phone := pairedVault(t)
	p, err := root.ReadPointer()
	if err != nil {
		t.Fatal(err)
	}
	oldGate, err := gate.ReadFile(root, p.Current)
	if err != nil {
		t.Fatal(err)
	}
	// Control: before the rotation, the phone's credential and the old gate open the old generation.
	saved := filepath.Join(t.TempDir(), "old.db")
	b, err := os.ReadFile(root.DatabasePath(p.Current))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(saved, b, 0o600); err != nil { //nolint:gosec // the test's own directory
		t.Fatal(err)
	}
	if err := openWithGate(t, oldGate, phone, saved); err != nil {
		t.Fatalf("control: %v", err)
	}

	if err := markers.Write(root, oldGate.ConnectorID, phone.RecipientID); err != nil {
		t.Fatal(err)
	}
	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	if s.RotateError() != nil || s.Generation() == p.Current || s.Epoch() != oldGate.Epoch+1 {
		t.Fatalf("no rotation: %v, %s, epoch %d", s.RotateError(), s.Generation(), s.Epoch())
	}
	if _, err := os.Stat(root.GenerationDir(p.Current)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the old generation stays: %v", err)
	}
	if err := openWithGate(t, oldGate, phone, root.DatabasePath(s.Generation())); !errors.Is(err, sqlcipher.ErrNotEncrypted) {
		t.Fatalf("the old credential with the old gate opens the new generation: %v", err)
	}
	if owed, err := RotationOwedOnDisk(root); err != nil || owed {
		t.Fatalf("owed after the rotation: %v, %v", owed, err)
	}
}

func TestChangedPassphraseOnlyInNewGeneration(t *testing.T) {
	ctx := context.Background()
	newPass := []byte("a brand new passphrase 2026")
	root := setup(t)

	// A crash just before the flip: the old passphrase still opens, the new one doesn't.
	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	restore := durable.SetHooks(durable.Hooks{Point: func(name string) error {
		if name == "pointer.written" {
			return durable.ErrCrash
		}
		return nil
	}})
	err = s.Rotate(ctx, Change{Passphrase: newPass}, testNow)
	restore()
	if !durable.IsCrash(err) {
		t.Fatalf("rotate: %v", err)
	}
	s.abandon()
	if _, err := open(t, root, newPass); !errors.Is(err, ErrWrongCredential) {
		t.Fatalf("new passphrase before the flip: %v", err)
	}
	s, err = open(t, root, testPassphrase)
	if err != nil {
		t.Fatalf("control: old passphrase before the flip: %v", err)
	}
	if gens, _ := root.Generations(); len(gens) != 1 {
		t.Fatalf("the half-made generation stays: %v", gens)
	}

	if err := s.Rotate(ctx, Change{Passphrase: newPass}, testNow); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := open(t, root, testPassphrase); !errors.Is(err, ErrWrongCredential) {
		t.Fatalf("old passphrase after the change: %v", err)
	}
	s, err = open(t, root, newPass)
	if err != nil {
		t.Fatalf("new passphrase: %v", err)
	}
	if s.Epoch() != FirstEpoch+1 {
		t.Fatalf("epoch %d", s.Epoch())
	}
	if gens, _ := root.Generations(); len(gens) != 1 {
		t.Fatalf("generations %v", gens)
	}
}

func TestNoRoomOwesRotation(t *testing.T) {
	root, phone := pairedVault(t)
	p, err := root.ReadPointer()
	if err != nil {
		t.Fatal(err)
	}
	if owed, err := RotationOwedOnDisk(root); err != nil || owed {
		t.Fatalf("control: owed %v, %v", owed, err)
	}
	if err := markers.Write(root, mustGate(t, root).ConnectorID, phone.RecipientID); err != nil {
		t.Fatal(err)
	}
	// The marker alone, for a pairing the gate lists, says a rotation is owed.
	if owed, err := RotationOwedOnDisk(root); err != nil || !owed {
		t.Fatalf("marker: owed %v, %v", owed, err)
	}

	freeBytes = func(string) (uint64, error) { return RotationSlack, nil }
	s, err := open(t, root, testPassphrase)
	freeBytes = durable.FreeBytes
	if err != nil {
		t.Fatalf("an owed rotation stopped the open: %v", err)
	}
	if !errors.Is(s.RotateError(), ErrRotationOwed) || !errors.Is(s.RotateError(), durable.ErrNoRoom) {
		t.Fatalf("rotate error: %v", s.RotateError())
	}
	if s.Generation() != p.Current {
		t.Fatal("the generation changed without room")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if g := mustGate(t, root); !g.RotationOwed || g.Pairing != nil {
		t.Fatalf("gate: owed %v, pairing %v", g.RotationOwed, g.Pairing)
	}
	if owed, err := RotationOwedOnDisk(root); err != nil || !owed {
		t.Fatalf("gate: owed %v, %v", owed, err)
	}

	// With room, the next open rotates.
	s, err = open(t, root, testPassphrase)
	if err != nil || s.RotateError() != nil {
		t.Fatalf("open with room: %v, %v", err, s.RotateError())
	}
	if s.Generation() == p.Current || mustGate(t, root).RotationOwed {
		t.Fatal("the owed rotation did not run")
	}
	if owed, err := RotationOwedOnDisk(root); err != nil || owed {
		t.Fatalf("after: owed %v, %v", owed, err)
	}
}

func TestOlderGenerationWithDatabaseSignalsOwed(t *testing.T) {
	root := setup(t)
	p, err := root.ReadPointer()
	if err != nil {
		t.Fatal(err)
	}
	if owed, err := RotationOwedOnDisk(root); err != nil || owed {
		t.Fatalf("control: owed %v, %v", owed, err)
	}
	other := vaultfs.NewGeneration()
	if err := os.MkdirAll(root.GenerationDir(other), 0o700); err != nil {
		t.Fatal(err)
	}
	// A generation without its database says nothing.
	if owed, err := RotationOwedOnDisk(root); err != nil || owed {
		t.Fatalf("empty generation: owed %v, %v", owed, err)
	}
	b, err := os.ReadFile(root.DatabasePath(p.Current))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root.DatabasePath(other), b, 0o600); err != nil { //nolint:gosec // the test's own directory
		t.Fatal(err)
	}
	if owed, err := RotationOwedOnDisk(root); err != nil || !owed {
		t.Fatalf("older generation with a database: owed %v, %v", owed, err)
	}
}

func mustGate(t *testing.T, root vaultfs.Root) *gate.Gate {
	t.Helper()
	g, _, err := gate.Current(root)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func recoveryCred(key []byte) Credential {
	return Credential{Kind: unlock.KindRecovery, Secret: []byte(unlock.RecoveryText(key))}
}

func TestRecoverySlotMadeReplacedRemoved(t *testing.T) {
	ctx := context.Background()
	root := setup(t)
	first, second := random(t, 32), random(t, 32)

	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Rotate(ctx, Change{RecoveryKey: first}, testNow); err != nil {
		t.Fatal(err)
	}
	firstGate := *s.gate
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// The code opens, and resets the passphrase.
	s, err = Open(ctx, root, recoveryCred(first), testNow)
	if err != nil {
		t.Fatalf("recovery code: %v", err)
	}
	reset := []byte("reset with the recovery code")
	if err := s.Rotate(ctx, Change{Passphrase: reset}, testNow); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := open(t, root, testPassphrase); !errors.Is(err, ErrWrongCredential) {
		t.Fatalf("old passphrase after the reset: %v", err)
	}
	s, err = open(t, root, reset)
	if err != nil {
		t.Fatalf("reset passphrase: %v", err)
	}

	if err := s.Rotate(ctx, Change{RecoveryKey: second}, testNow); err != nil {
		t.Fatal(err)
	}
	current := root.DatabasePath(s.Generation())
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, root, recoveryCred(first), testNow); !errors.Is(err, ErrWrongCredential) {
		t.Fatalf("replaced code: %v", err)
	}
	// The replaced code with the gate it was listed in opens nothing current.
	if err := openWithGate(t, &firstGate, recoveryCred(first), current); !errors.Is(err, sqlcipher.ErrNotEncrypted) {
		t.Fatalf("replaced code with its old gate: %v", err)
	}
	s, err = Open(ctx, root, recoveryCred(second), testNow)
	if err != nil {
		t.Fatalf("control: new code: %v", err)
	}
	if err := s.Rotate(ctx, Change{RemoveRecovery: true}, testNow); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, root, recoveryCred(second), testNow); !errors.Is(err, ErrWrongCredential) {
		t.Fatalf("removed code: %v", err)
	}
	if g := mustGate(t, root); g.SlotOf(unlock.KindRecovery) != nil || len(g.Slots) != 1 {
		t.Fatalf("gate lists %d slots", len(g.Slots))
	}
}
