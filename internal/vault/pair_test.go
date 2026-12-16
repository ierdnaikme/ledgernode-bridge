package vault

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/phonetest"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/pair"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// pairRequest makes a QR for the vault and a fake phone's checked request for it.
func pairRequest(t *testing.T, root vaultfs.Root) (*phonetest.Pairing, pair.Phone) {
	t.Helper()
	key, err := LoadBridgeKey(root)
	if err != nil {
		t.Fatal(err)
	}
	qr := pair.QR{BridgeKey: key.Public().(ed25519.PublicKey), Origin: "https://bridge.example.com", Secret: random(t, 32)}
	text, err := qr.Text()
	if err != nil {
		t.Fatal(err)
	}
	ph, err := phonetest.StartPairing(string(text))
	if err != nil {
		t.Fatal(err)
	}
	checked, err := pair.CheckRequest(qr, ph.Body)
	if err != nil {
		t.Fatal(err)
	}
	return ph, checked
}

// pairThrough pairs a fake phone in an open session and reads the answer as the phone does.
func pairThrough(t *testing.T, s *Session) (Paired, *phonetest.Phone) {
	t.Helper()
	ph, checked := pairRequest(t, s.root)
	p, err := s.Pair(context.Background(), checked, ph.Body, testNow)
	if err != nil {
		t.Fatalf("pair: %v", err)
	}
	phone, err := ph.Finish(p.Answer)
	if err != nil {
		t.Fatalf("the phone refuses the answer: %v", err)
	}
	return p, phone
}

func currentGate(t *testing.T, root vaultfs.Root) *gate.Gate {
	t.Helper()
	g, _, err := gate.Current(root)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func phoneCred(t *testing.T, phone *phonetest.Phone) Credential {
	t.Helper()
	id, err := wire.ParseUUID(phone.RecipientID)
	if err != nil {
		t.Fatal(err)
	}
	return device(id, phone.Credential)
}

// Every pairing makes a new root, the first one and each replacement; the answer carries the epoch the
// gate publishes, and the credential it seals opens the vault.
func TestEveryPairingMakesANewRoot(t *testing.T) {
	root := setup(t)
	epoch := currentGate(t, root).Epoch
	var phones []*phonetest.Phone
	for i := range 3 {
		s, err := open(t, root, testPassphrase)
		if err != nil {
			t.Fatal(err)
		}
		p, phone := pairThrough(t, s)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		g := currentGate(t, root)
		if g.Epoch != epoch+1 || p.Epoch != g.Epoch || phone.HighestEpoch != g.Epoch || g.RotationOwed || p.RotateError != nil {
			t.Fatalf("pairing %d: epoch %d → gate %d, answer %d, owed %v, %v", i, epoch, g.Epoch, p.Epoch, g.RotationOwed, p.RotateError)
		}
		if g.Pairing == nil || g.Pairing.RecipientID.String() != phone.RecipientID || p.Replaced != min(i, 1) {
			t.Fatalf("pairing %d: gate pairing %+v, replaced %d", i, g.Pairing, p.Replaced)
		}
		epoch = g.Epoch
		phones = append(phones, phone)
	}
	// The last phone's credential opens the vault; each earlier one opens nothing.
	last := phones[len(phones)-1]
	s, err := Open(context.Background(), root, phoneCred(t, last), testNow)
	if err != nil {
		t.Fatalf("the paired phone: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, old := range phones[:len(phones)-1] {
		if _, err := Open(context.Background(), root, phoneCred(t, old), testNow); err == nil {
			t.Fatal("a replaced phone opens the vault")
		}
	}
}

// Replacing a phone: the old pairing gets its marker, leaves the database and the gate, loses its
// outbox and its open delivery, and its old secret with the old gate opens nothing current.
func TestPairReplacesThePhone(t *testing.T) {
	ctx := context.Background()
	root := setup(t)
	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	oldRecipient, oldCred := pairTestPhone(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	p0, err := root.ReadPointer()
	if err != nil {
		t.Fatal(err)
	}
	oldGate := currentGate(t, root)
	// Control: before the new pairing, the old phone opens the vault and has its outbox.
	if s, err := Open(ctx, root, device(oldRecipient, oldCred), testNow); err != nil {
		t.Fatalf("control: %v", err)
	} else if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(root.OutboxDir(oldRecipient)); err != nil {
		t.Fatalf("control: %v", err)
	}

	s, err = open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := pairThrough(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if p.Replaced != 1 || !markers.Refused(root, oldGate.ConnectorID, oldRecipient) {
		t.Fatalf("replaced %d, marker %v", p.Replaced, markers.Refused(root, oldGate.ConnectorID, oldRecipient))
	}
	if _, err := os.Stat(root.OutboxDir(oldRecipient)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the old outbox stays: %v", err)
	}
	g := currentGate(t, root)
	for _, slot := range g.Slots {
		if slot.Kind == unlock.KindDevice && slot.RecipientID == oldRecipient {
			t.Fatal("the gate still lists the old device slot")
		}
	}
	if _, err := Open(ctx, root, device(oldRecipient, oldCred), testNow); err == nil {
		t.Fatal("the old phone opens the vault")
	}
	if err := openWithGate(t, oldGate, device(oldRecipient, oldCred), root.DatabasePath(currentPointer(t, root).Current)); err == nil {
		t.Fatal("the old secret with the old gate opens the current database")
	}
	if currentPointer(t, root).Current == p0.Current {
		t.Fatal("no new generation")
	}
	s, err = open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	var revoked, voided int
	if err := s.DB().QueryRowContext(ctx, `SELECT (SELECT count(*) FROM revoked_pairings WHERE recipient_id = ?),
        (SELECT count(*) FROM deliveries WHERE recipient_id = ? AND state = 'void')`,
		oldRecipient.Bytes(), oldRecipient.Bytes()).Scan(&revoked, &voided); err != nil {
		t.Fatal(err)
	}
	if revoked != 1 || voided != 1 {
		t.Fatalf("revoked %d, void deliveries %d", revoked, voided)
	}
}

func currentPointer(t *testing.T, root vaultfs.Root) vaultfs.Pointer {
	t.Helper()
	p, err := root.ReadPointer()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Without room for the new root, the pairing is stored and answered all the same: the rotation is
// owed, the answer carries the epoch the gate still publishes, and the next open makes the new root.
func TestPairWithoutRoomForTheRoot(t *testing.T) {
	root := setup(t)
	epoch := currentGate(t, root).Epoch
	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	freeBytes = func(string) (uint64, error) { return 0, nil }
	p, phone := pairThrough(t, s)
	freeBytes = durable.FreeBytes
	_ = s.Close()
	g := currentGate(t, root)
	if p.RotateError == nil || !g.RotationOwed || g.Epoch != epoch || p.Epoch != epoch || phone.HighestEpoch != epoch {
		t.Fatalf("rotate error %v, owed %v, gate epoch %d, answer %d", p.RotateError, g.RotationOwed, g.Epoch, p.Epoch)
	}
	// The phone's credential opens the vault, and that open makes the owed root.
	s, err = Open(context.Background(), root, phoneCred(t, phone), testNow)
	if err != nil {
		t.Fatalf("the new phone: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if g := currentGate(t, root); g.RotationOwed || g.Epoch != epoch+1 {
		t.Fatalf("after the next open: owed %v, epoch %d", g.RotationOwed, g.Epoch)
	}
}

// On a new host after a restore the markers' directory is missing; pair makes it with the old
// phone's marker already in it.
func TestPairMakesTheMarkersDirectory(t *testing.T) {
	root := setup(t)
	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	oldRecipient, _ := pairTestPhone(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	conn := currentGate(t, root).ConnectorID
	if err := os.RemoveAll(root.RevokedDir(conn)); err != nil {
		t.Fatal(err)
	}
	s, err = open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	_, phone := pairThrough(t, s)
	_ = s.Close()
	if !markers.HasDir(root, conn) || !markers.Refused(root, conn, oldRecipient) {
		t.Fatal("no directory, or the old phone has no marker in it")
	}
	newRecipient, _ := wire.ParseUUID(phone.RecipientID)
	if markers.Refused(root, conn, newRecipient) {
		t.Fatal("the new phone is shut out")
	}
}

// A passphrase prepared once opens the vault later without running Argon2id again; a wrong one
// opens nothing.
func TestPreparePassphrase(t *testing.T) {
	root := setup(t)
	if _, err := PreparePassphrase(root, []byte("not the passphrase at all")); !errors.Is(err, ErrWrongCredential) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	cred, err := PreparePassphrase(root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	before := argonRuns.Load()
	s, err := Open(context.Background(), root, cred, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if argonRuns.Load() != before {
		t.Fatal("the open ran Argon2id again")
	}
	// Control: the passphrase itself runs it.
	s, err = open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if argonRuns.Load() == before {
		t.Fatal("control: an open with the passphrase ran no Argon2id")
	}
}
