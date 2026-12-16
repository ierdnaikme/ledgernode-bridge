package vault

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

func random(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// slotFor makes a slot of the session's root for a new credential.
func slotFor(t *testing.T, s *Session, kind unlock.Kind, recipient wire.UUID) (gate.Slot, []byte) {
	t.Helper()
	cred := random(t, 32)
	id := wire.NewUUID()
	ks, err := unlock.DeriveSlot(cred, s.ConnectorID(), kind, id)
	if err != nil {
		t.Fatal(err)
	}
	ks.Wipe()
	w, err := unlock.Wrap(rand.Reader, s.rootKey, ks.Public, unlock.WrapperAAD(s.ConnectorID(), recipient, kind, id, s.Epoch()))
	if err != nil {
		t.Fatal(err)
	}
	return gate.Slot{Kind: kind, ID: id, RecipientID: recipient, PublicKey: ks.Public, Wrapper: w}, cred
}

// pairTestPhone stores a pairing, its device slot, an open delivery and an outbox directory, as a
// pairing will, and writes the gate.
func pairTestPhone(t *testing.T, s *Session) (wire.UUID, []byte) {
	t.Helper()
	ctx := context.Background()
	recipient := wire.NewUUID()
	slot, cred := slotFor(t, s, unlock.KindDevice, recipient)
	signing, _ := wire.DeriveP256(random(t, 32))
	recipientKey, _ := wire.DeriveP256(random(t, 32))
	delivery := wire.NewUUID()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO slots(slot_id, kind, recipient_id, public_key, wrapper_enc, wrapper_ct, created_at)
          VALUES (?, 'device', ?, ?, ?, ?, 0)`, []any{slot.ID.Bytes(), recipient.Bytes(), slot.PublicKey, slot.Wrapper.Enc, slot.Wrapper.CT}},
		{`INSERT INTO pairing(singleton, recipient_id, slot_id, installation_id, token_sha256, signing_key,
          recipient_key, recipient_key_id, paired_at) VALUES (1, ?, ?, ?, ?, ?, ?, ?, 0)`,
			[]any{recipient.Bytes(), slot.ID.Bytes(), wire.NewUUID().Bytes(), random(t, 32), signing, recipientKey, random(t, 32)}},
		{`INSERT INTO deliveries(delivery_id, recipient_id, state, created_at, batch_count, from_revision, to_revision)
          VALUES (?, ?, 'open', 0, 1, 0, 1)`, []any{delivery.Bytes(), recipient.Bytes()}},
		{`INSERT INTO batches(export_id, delivery_id, number, size, sha256, row_count, first_revision, last_revision)
          VALUES (?, ?, 1, 300, ?, 1, 1, 1)`, []any{wire.NewUUID().Bytes(), delivery.Bytes(), random(t, 32)}},
		{`INSERT INTO pairing_outbox(recipient_id, manifest_version, watermark) VALUES (?, 1, 0)`, []any{recipient.Bytes()}},
	} {
		if _, err := s.DB().ExecContext(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(s.root.OutboxDir(recipient), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.root.OutboxDir(recipient), "manifest"), []byte("m"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.repairGate(ctx); err != nil {
		t.Fatal(err)
	}
	return recipient, cred
}

func count(t *testing.T, s *Session, q string, args ...any) int {
	t.Helper()
	var n int
	if err := s.DB().QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

func device(recipient wire.UUID, cred []byte) Credential {
	return Credential{Kind: unlock.KindDevice, Secret: cred, RecipientID: recipient}
}

func TestMarkerAloneRemovesPairing(t *testing.T) {
	ctx := context.Background()
	root := setup(t)
	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	recipient, cred := pairTestPhone(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Control: without a marker the phone's credential opens and the pairing stays.
	s, err = Open(ctx, root, device(recipient, cred), testNow)
	if err != nil {
		t.Fatalf("control: device open: %v", err)
	}
	if count(t, s, `SELECT count(*) FROM pairing`) != 1 {
		t.Fatal("control: the pairing is gone")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	if err := markers.Write(root, s.ConnectorID(), recipient); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, root, device(recipient, cred), testNow); !errors.Is(err, ErrRevoked) {
		t.Fatalf("device open after a marker: %v", err)
	}
	s, err = open(t, root, testPassphrase)
	if err != nil {
		t.Fatalf("passphrase open after a marker: %v", err)
	}
	r := recipient.Bytes()
	for q, want := range map[string]int{
		`SELECT count(*) FROM pairing`:                                                     0,
		`SELECT count(*) FROM slots WHERE kind = 'device'`:                                 0,
		`SELECT count(*) FROM revoked_pairings WHERE recipient_id = ?1`:                    1,
		`SELECT count(*) FROM deliveries WHERE recipient_id = ?1 AND state = 'void'`:       1,
		`SELECT count(*) FROM pairing_outbox WHERE recipient_id = ?1`:                      0,
		`SELECT rotation_owed FROM vault_state WHERE ?1 IS NOT NULL`:                       0, // the open rotated
		`SELECT storage_key_epoch FROM installation WHERE ?1 IS NOT NULL`:                  FirstEpoch + 1,
		`SELECT count(*) FROM slots WHERE kind = 'passphrase' AND ?1 IS NOT NULL`:          1,
		`SELECT count(*) FROM deliveries WHERE recipient_id = ?1 AND ended_at IS NOT NULL`: 1,
	} {
		if got := count(t, s, q, r); got != want {
			t.Errorf("%s: %d, want %d", q, got, want)
		}
	}
	if _, err := os.Stat(root.OutboxDir(recipient)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the outbox stays: %v", err)
	}
	g, _, err := gate.Current(root)
	if err != nil {
		t.Fatal(err)
	}
	if g.Pairing != nil || g.SlotOf(unlock.KindDevice) != nil || g.RotationOwed || g.Epoch != FirstEpoch+1 {
		t.Fatalf("gate after the marker: pairing %v, owed %v", g.Pairing, g.RotationOwed)
	}
}

func TestGateListingUnstoredSlotIsRepaired(t *testing.T) {
	ctx := context.Background()
	root := setup(t)
	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	phantom, key := slotFor(t, s, unlock.KindRecovery, wire.UUID{})
	g := *s.gate
	g.Slots = append(append([]gate.Slot(nil), g.Slots...), phantom)
	gen := s.Generation()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// The gate lists a recovery slot the database never stored, as a crash between the two can leave.
	if err := gate.Publish(root, gen, &g); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteChecksums(gen); err != nil {
		t.Fatal(err)
	}
	recovery := Credential{Kind: unlock.KindRecovery, Secret: []byte(unlock.RecoveryText(key))}
	if _, err := Open(ctx, root, recovery, testNow); !errors.Is(err, ErrRevoked) {
		t.Fatalf("the unstored slot's own credential: %v", err)
	}
	if listed, err := gate.ReadFile(root, gen); err != nil || listed.SlotOf(unlock.KindRecovery) == nil {
		t.Fatalf("a refused open repaired the gate: %v", err)
	}

	s, err = open(t, root, testPassphrase)
	if err != nil {
		t.Fatalf("the passphrase no longer opens: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	repaired, err := gate.ReadFile(root, gen)
	if err != nil {
		t.Fatal(err)
	}
	if repaired.SlotOf(unlock.KindRecovery) != nil || len(repaired.Slots) != 1 {
		t.Fatalf("gate still lists %d slots", len(repaired.Slots))
	}
	if _, err := Open(ctx, root, recovery, testNow); !errors.Is(err, ErrWrongCredential) {
		t.Fatalf("recovery after the repair: %v", err)
	}
}

// A killed build leaves a building delivery, which has no batches and can't be void. A marker then
// deletes it, and the open goes on.
func TestMarkerWithABuildingDelivery(t *testing.T) {
	root := setup(t)
	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	recipient, _ := pairTestPhone(t, s)
	if _, err := s.DB().ExecContext(context.Background(), `UPDATE deliveries SET state = 'building', batch_count = 0`); err != nil {
		t.Fatal(err)
	}
	if count(t, s, `SELECT count(*) FROM deliveries WHERE state = 'building'`) != 1 {
		t.Fatal("control: no building delivery")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := markers.Write(root, s.ConnectorID(), recipient); err != nil {
		t.Fatal(err)
	}
	s, err = open(t, root, testPassphrase)
	if err != nil {
		t.Fatalf("open after a marker: %v", err)
	}
	if n := count(t, s, `SELECT count(*) FROM deliveries`); n != 0 {
		t.Fatalf("%d deliveries remain", n)
	}
	if n := count(t, s, `SELECT count(*) FROM pairing`); n != 0 {
		t.Fatal("the pairing remains")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreWithoutMarkersDirRevokesNothing(t *testing.T) {
	ctx := context.Background()
	root := setup(t)
	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	recipient, cred := pairTestPhone(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(root.RevokedDir(s.ConnectorID())); err != nil {
		t.Fatal(err)
	}
	// No markers' directory: every phone is refused, but the passphrase opens and the pairing stays.
	if _, err := Open(ctx, root, device(recipient, cred), testNow); !errors.Is(err, ErrRevoked) {
		t.Fatalf("device open without the markers' directory: %v", err)
	}
	s, err = open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	if count(t, s, `SELECT count(*) FROM pairing`) != 1 || count(t, s, `SELECT rotation_owed FROM vault_state`) != 0 {
		t.Fatal("a missing markers' directory revoked the pairing")
	}
}
