//go:build fakebank

package vault

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/fakebank"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

// Upgrade migrates into a new generation with keep; an older binary refuses the upgraded database;
// rollback points back to the kept generation; a phone revoked before the rollback stays out; and
// pairing again succeeds.
func TestUpgradeRollbackAndRevokedPhoneStaysOut(t *testing.T) {
	LightArgon2ForTests()
	const pass = "correct-horse-battery-staple-99"
	root := vaultfs.Root{Data: t.TempDir(), Identity: t.TempDir()}
	ctx := t.Context()

	t.Setenv("LNB_TEST_EXTRA_MIGRATION", "")
	if _, err := Setup(ctx, root, []byte(pass), time.Now()); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, root, Passphrase([]byte(pass)), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tp, err := PairForTests(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	oldGen := s.Generation()
	connID := s.ConnectorID()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Upgrade: open with the extra migration enabled.
	t.Setenv("LNB_TEST_EXTRA_MIGRATION", "1")
	sUp, err := Open(ctx, root, Passphrase([]byte(pass)), time.Now())
	if err != nil {
		t.Fatalf("upgrade open: %v", err)
	}
	newGen := sUp.Generation()
	if newGen == oldGen {
		t.Fatal("upgrade did not create a new generation")
	}
	if err := sUp.Close(); err != nil {
		t.Fatal(err)
	}
	p, err := root.ReadPointer()
	if err != nil {
		t.Fatal(err)
	}
	if p.Current != newGen || p.Keep != oldGen {
		t.Fatalf("pointer after upgrade: %+v, want current=%s keep=%s", p, newGen, oldGen)
	}

	// Revoke the phone before rolling back.
	if _, err := markers.RevokePhone(root); err != nil {
		t.Fatal(err)
	}

	// Switch back to the older binary (without extra migration): opening the upgraded DB is refused.
	t.Setenv("LNB_TEST_EXTRA_MIGRATION", "")
	if _, err := Open(ctx, root, Passphrase([]byte(pass)), time.Now()); !errors.Is(err, state.ErrFutureSchema) {
		t.Fatalf("old binary opening upgraded DB: got %v, want ErrFutureSchema", err)
	}

	// Roll back to the kept generation.
	kept, err := Rollback(ctx, root)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if kept != oldGen {
		t.Fatalf("Rollback returned %s, want %s", kept, oldGen)
	}
	p, err = root.ReadPointer()
	if err != nil {
		t.Fatal(err)
	}
	if p.Current != oldGen || p.Keep != "" {
		t.Fatalf("pointer after rollback: %+v", p)
	}
	if _, err := os.Stat(root.GenerationDir(newGen)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("newer generation %s still exists after rollback: %v", newGen, err)
	}

	// The phone revoked before the rollback stays out.
	if !markers.Refused(root, connID, tp.RecipientID) {
		t.Fatal("revoked phone marker missing after rollback")
	}
	if _, err := Open(ctx, root, Credential{Kind: unlock.KindDevice, Secret: tp.Credential, RecipientID: tp.RecipientID}, time.Now()); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked phone after rollback: got %v, want ErrRevoked", err)
	}

	// Opening with the passphrase applies the marker, rotates, and pairing a new phone works.
	sBack, err := Open(ctx, root, Passphrase([]byte(pass)), time.Now())
	if err != nil {
		t.Fatalf("open after rollback: %v", err)
	}
	if _, err := PairForTests(ctx, sBack); err != nil {
		t.Fatalf("re-pair after rollback: %v", err)
	}
	if err := sBack.Close(); err != nil {
		t.Fatal(err)
	}
}

// The first delivery built after an upgrade ends keeping the previous generation.
func TestFirstDeliveryAfterUpgradeEndsKeep(t *testing.T) {
	LightArgon2ForTests()
	const pass = "correct-horse-battery-staple-99"
	root := vaultfs.Root{Data: t.TempDir(), Identity: t.TempDir()}
	ctx := t.Context()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	t.Setenv("LNB_TEST_EXTRA_MIGRATION", "")
	if _, err := Setup(ctx, root, []byte(pass), now); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, root, Passphrase([]byte(pass)), now)
	if err != nil {
		t.Fatal(err)
	}
	tp, err := PairForTests(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fakebank.Install(ctx, s.DB().DB, fakebank.Small, fakebank.EnableBanking, now); err != nil {
		t.Fatal(err)
	}
	oldGen := s.Generation()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Upgrade, fetch, and build first delivery.
	t.Setenv("LNB_TEST_EXTRA_MIGRATION", "1")
	sUp, err := Open(ctx, root, Passphrase([]byte(pass)), now)
	if err != nil {
		t.Fatal(err)
	}
	pBefore, err := root.ReadPointer()
	if err != nil || pBefore.Keep != oldGen {
		t.Fatalf("expected keep=%s after upgrade, got %+v (%v)", oldGen, pBefore, err)
	}

	bank, err := fakebank.New(fakebank.Small, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sUp.Fetch(ctx, FetchConfig{
		EnableBanking: bank.EnableBanking(),
		Recipient:     tp.RecipientID,
		Deadline:      now.Add(time.Minute),
		Now:           func() time.Time { return now },
	}); err != nil {
		t.Fatal(err)
	}
	out, err := sUp.Build(ctx, tp.RecipientID, "1.0.0-test", now)
	if err != nil || !out.Built {
		t.Fatalf("Build: built=%v err=%v", out.Built, err)
	}
	if err := sUp.Close(); err != nil {
		t.Fatal(err)
	}

	pAfter, err := root.ReadPointer()
	if err != nil {
		t.Fatal(err)
	}
	if pAfter.Keep != "" {
		t.Fatalf("keep was not cleared after first delivery: %+v", pAfter)
	}
	if _, err := os.Stat(root.GenerationDir(oldGen)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("kept generation %s was not deleted after first delivery: %v", oldGen, err)
	}
}

// An I/O error while the upgrade writes the pointer never deletes the generation the pointer names.
// After the rename (a failed directory sync, say) the pointer already names the new generation, so it
// must stay and open; before the rename (the control) the pointer still names the old one, the new
// generation is removed, and the next open upgrades again.
func TestUpgradePointerErrorKeepsTheGenerationThePointerNames(t *testing.T) {
	LightArgon2ForTests()
	const pass = "correct-horse-battery-staple-99"
	for _, c := range []struct {
		point   string
		flipped bool
	}{
		{"pointer.synced", false},
		{"pointer.renamed", true},
		{"pointer.dirsynced", true},
	} {
		t.Run(c.point, func(t *testing.T) {
			root := vaultfs.Root{Data: t.TempDir(), Identity: t.TempDir()}
			ctx := t.Context()
			t.Setenv("LNB_TEST_EXTRA_MIGRATION", "")
			if _, err := Setup(ctx, root, []byte(pass), time.Now()); err != nil {
				t.Fatal(err)
			}
			before, err := root.ReadPointer()
			if err != nil {
				t.Fatal(err)
			}

			t.Setenv("LNB_TEST_EXTRA_MIGRATION", "1")
			injected := errors.New("injected I/O error")
			restore := durable.SetHooks(durable.Hooks{Point: func(name string) error {
				if name == c.point {
					return injected
				}
				return nil
			}})
			s, err := Open(ctx, root, Passphrase([]byte(pass)), time.Now())
			restore()
			if err == nil {
				_ = s.Close()
				t.Fatal("the upgrade succeeded through the injected error")
			}

			p, err := root.ReadPointer()
			if err != nil {
				t.Fatal(err)
			}
			if flipped := p.Current != before.Current; flipped != c.flipped {
				t.Fatalf("pointer flipped %v, want %v", flipped, c.flipped)
			}
			if _, err := os.Stat(root.GenerationDir(p.Current)); err != nil {
				t.Fatalf("the generation the pointer names is gone: %v", err)
			}
			gens, err := root.Generations()
			if err != nil {
				t.Fatal(err)
			}
			if !c.flipped && len(gens) != 1 {
				t.Fatalf("a failed upgrade left generations %v", gens)
			}

			if err := Start(root); err != nil {
				t.Fatal(err)
			}
			s, err = Open(ctx, root, Passphrase([]byte(pass)), time.Now())
			if err != nil {
				t.Fatalf("the next open: %v", err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A rollback whose pointer write fails leaves the current generation as a crash left it: open marks
// in both places and no checksum file. The next open must still take it for a crash, not a torn copy.
func TestRollbackPointerFailureKeepsOpenMarks(t *testing.T) {
	LightArgon2ForTests()
	const pass = "correct-horse-battery-staple-99"
	root := vaultfs.Root{Data: t.TempDir(), Identity: t.TempDir()}
	ctx := t.Context()
	t.Setenv("LNB_TEST_EXTRA_MIGRATION", "")
	if _, err := Setup(ctx, root, []byte(pass), time.Now()); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LNB_TEST_EXTRA_MIGRATION", "1")
	s, err := Open(ctx, root, Passphrase([]byte(pass)), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	newGen, connID := s.Generation(), s.ConnectorID()
	s.abandon() // a kill while open: the marks stay and the checksum file is gone
	if _, err := os.Stat(root.ChecksumsPath(newGen)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("control: the open generation has a checksum file: %v", err)
	}
	if crashed, err := crashedHere(root, connID); err != nil || !crashed {
		t.Fatalf("control: crashed %v, %v", crashed, err)
	}

	ioErr := errors.New("injected I/O error")
	restore := durable.SetHooks(durable.Hooks{Point: func(name string) error {
		if name == "pointer.created" {
			return ioErr
		}
		return nil
	}})
	_, err = Rollback(ctx, root)
	restore()
	if !errors.Is(err, ioErr) {
		t.Fatalf("Rollback: %v, want the injected error", err)
	}
	if p, _ := root.ReadPointer(); p.Current != newGen {
		t.Fatalf("the pointer moved: %+v", p)
	}
	if gen, err := TornGeneration(root); err != nil || gen != "" {
		t.Fatalf("after the failed rollback the current generation reads as torn: %q, %v", gen, err)
	}
}
