package vault

import (
	"context"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

// killBehindFlip changes the passphrase and kills the rotation right after the pointer's flip, before
// the old generation is deleted. It returns the old generation and its gate.
func killBehindFlip(t *testing.T, root vaultfs.Root) (vaultfs.Generation, *gate.Gate) {
	t.Helper()
	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	old := s.Generation()
	oldGate := *s.gate
	restore := durable.SetHooks(durable.Hooks{Point: func(name string) error {
		if name == "pointer.dirsynced" {
			return durable.ErrCrash
		}
		return nil
	}})
	err = s.Rotate(context.Background(), Change{Passphrase: []byte("the passphrase after the flip")}, testNow)
	restore()
	if !durable.IsCrash(err) {
		t.Fatalf("rotate: %v", err)
	}
	s.abandon()
	if p, _ := root.ReadPointer(); p.Current == old {
		t.Fatal("the pointer did not flip")
	}
	return old, &oldGate
}

func TestStartDeletesGenerationBehindFlip(t *testing.T) {
	// Control: without the start step, the removed passphrase with the old gate opens the old
	// generation, which a kill behind the flip left on disk.
	root := setup(t)
	old, oldGate := killBehindFlip(t, root)
	if err := openWithGate(t, oldGate, Passphrase(testPassphrase), root.DatabasePath(old)); err != nil {
		t.Fatalf("control: %v", err)
	}
	if owed, err := RotationOwedOnDisk(root); err != nil || !owed {
		t.Fatalf("control: owed %v, %v", owed, err)
	}

	if err := Start(root); err != nil {
		t.Fatal(err)
	}
	gens, err := root.Generations()
	if err != nil {
		t.Fatal(err)
	}
	p, _ := root.ReadPointer()
	if len(gens) != 1 || gens[0] != p.Current {
		t.Fatalf("generations after start: %v", gens)
	}
	if err := openWithGate(t, oldGate, Passphrase(testPassphrase), root.DatabasePath(old)); err == nil {
		t.Fatal("the removed passphrase still opens the old generation")
	}
	if owed, err := RotationOwedOnDisk(root); err != nil || owed {
		t.Fatalf("owed after start: %v, %v", owed, err)
	}
	if _, err := open(t, root, []byte("the passphrase after the flip")); err != nil {
		t.Fatalf("the new passphrase: %v", err)
	}
}

func TestStartSparesKeptGenerationAndNoVault(t *testing.T) {
	if err := Start(testRoot(t)); err != nil {
		t.Fatalf("no vault: %v", err)
	}
	root := setup(t)
	p, err := root.ReadPointer()
	if err != nil {
		t.Fatal(err)
	}
	kept := vaultfs.NewGeneration()
	stray := vaultfs.NewGeneration()
	for _, g := range []vaultfs.Generation{kept, stray} {
		if err := durable.Mkdir("generation", root.GenerationDir(g), vaultfs.DirMode); err != nil {
			t.Fatal(err)
		}
	}
	if err := root.WritePointer(vaultfs.Pointer{Current: p.Current, Keep: kept}); err != nil {
		t.Fatal(err)
	}
	if err := Start(root); err != nil {
		t.Fatal(err)
	}
	gens, err := root.Generations()
	if err != nil {
		t.Fatal(err)
	}
	has := map[vaultfs.Generation]bool{}
	for _, g := range gens {
		has[g] = true
	}
	if !has[p.Current] || !has[kept] || has[stray] || len(gens) != 2 {
		t.Fatalf("generations after start: %v", gens)
	}
}
