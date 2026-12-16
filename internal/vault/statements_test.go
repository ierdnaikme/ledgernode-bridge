//go:build fakebank

package vault

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/fakebank"
	"github.com/ierdnaikme/ledgernode-bridge/internal/outbox"
	protooutbox "github.com/ierdnaikme/ledgernode-bridge/internal/proto/outbox"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// phoneKey is a P-256 signing key, as the phone's Secure Enclave key.
type phoneKey struct{ *ecdsa.PrivateKey }

func newPhoneKey(t *testing.T) phoneKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return phoneKey{k}
}

func (k phoneKey) public(t *testing.T) []byte {
	t.Helper()
	b, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sign is the phone's raw r || s signature over the message.
func (k phoneKey) sign(t *testing.T, message []byte) []byte {
	t.Helper()
	h := sha256.Sum256(message)
	r, s, err := ecdsa.Sign(rand.Reader, k.PrivateKey, h[:])
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out
}

// deliveryHarness has an open delivery of three batches and the phone's signing key.
type deliveryHarness struct {
	*buildHarness
	phone    phoneKey
	delivery wire.UUID
	batches  []outbox.Batch
}

func newDeliveryHarness(t *testing.T) *deliveryHarness {
	t.Helper()
	return newDeliveryHarnessFor(t, fakebank.History25k, 3)
}

func newDeliveryHarnessFor(t *testing.T, scenario fakebank.Scenario, wantBatches int) *deliveryHarness {
	t.Helper()
	h := newBuildHarness(t, scenario)
	phone := newPhoneKey(t)
	exec(t, h.s, `UPDATE pairing SET signing_key = x'`+hex.EncodeToString(phone.public(t))+`'`)
	h.fetch(t)
	out := h.build(t)
	if out.Cut.Batches != wantBatches {
		t.Fatalf("%+v", out)
	}
	batches, err := outbox.Batches(context.Background(), h.s.DB(), out.Delivery)
	if err != nil {
		t.Fatal(err)
	}
	return &deliveryHarness{buildHarness: h, phone: phone, delivery: out.Delivery, batches: batches}
}

// store writes what front stores for the phone's acknowledgement of batch n, signed by key.
func (h *deliveryHarness) store(t *testing.T, n int, key phoneKey) {
	t.Helper()
	b := h.batches[n-1]
	body := protooutbox.AckBody(h.delivery, b.ExportID, uint64(n)) //nolint:gosec // 1 to 3
	message := wire.PhoneMessage(wire.OpAck, h.s.ConnectorID().String(), h.recipient.String(), "", body)
	stored := protooutbox.EncodeStored(key.sign(t, message), body)
	if err := os.WriteFile(h.s.root.StatementPath(h.recipient, b.ExportID, false), stored, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h *deliveryHarness) apply(t *testing.T) StatementsOutcome {
	t.Helper()
	out, err := h.s.applyStatements(context.Background(), h.now)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (h *deliveryHarness) watermark(t *testing.T) int64 {
	t.Helper()
	w, err := outbox.Watermark(context.Background(), h.s.DB(), h.recipient)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func (h *deliveryHarness) exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestStoredAcknowledgementsAreApplied(t *testing.T) {
	h := newDeliveryHarness(t)
	h.store(t, 1, h.phone)
	h.store(t, 2, h.phone)
	if out := h.apply(t); out.Applied != 2 || out.Unusable != 0 {
		t.Fatalf("%+v", out)
	}
	if w := h.watermark(t); w != h.batches[1].LastRevision {
		t.Fatalf("watermark %d, want the end of batch 2, %d", w, h.batches[1].LastRevision)
	}
	_, m := h.manifest(t)
	if m.Version != 2 || len(m.Batches) != 1 || m.Batches[0].Number != 3 {
		t.Fatalf("manifest %+v", m)
	}
	for _, b := range h.batches[:2] {
		if h.exists(h.s.root.StatementPath(h.recipient, b.ExportID, false)) || h.exists(h.s.root.BatchPath(h.recipient, b.ExportID)) {
			t.Fatal("an applied batch's statement or file is still there")
		}
	}
	if !h.exists(h.s.root.BatchPath(h.recipient, h.batches[2].ExportID)) {
		t.Fatal("the waiting batch's file is gone")
	}

	// Applied twice changes nothing: same version, same bytes.
	before, _ := h.manifest(t)
	h.store(t, 2, h.phone) // the phone sends it again; front stores it again
	if out := h.apply(t); out.Applied != 0 || out.Settled != 1 {
		t.Fatalf("again: %+v", out)
	}
	after, _ := h.manifest(t)
	if !bytes.Equal(before, after) || h.watermark(t) != h.batches[1].LastRevision {
		t.Fatal("applying again changed something")
	}

	// The last acknowledgement settles the delivery: nothing waits, no file is left.
	h.store(t, 3, h.phone)
	if out := h.apply(t); out.Applied != 1 {
		t.Fatalf("%+v", out)
	}
	_, m = h.manifest(t)
	if !m.DeliveryID.IsZero() || len(m.Batches) != 0 || m.Version != 3 {
		t.Fatalf("settled manifest %+v", m)
	}
	entries, _ := os.ReadDir(h.s.root.OutboxDir(h.recipient))
	if len(entries) != 1 {
		t.Fatalf("%d files, want the manifest alone", len(entries))
	}
}

func TestAForgedStoredFileIsIgnored(t *testing.T) {
	h := newDeliveryHarness(t)
	// A file under batch 1's name, signed by another key.
	h.store(t, 1, newPhoneKey(t))
	if out := h.apply(t); out.Applied != 0 || out.Unusable != 1 {
		t.Fatalf("forged: %+v", out)
	}
	if h.watermark(t) != 0 {
		t.Fatal("a forged acknowledgement moved the watermark")
	}
	if h.exists(h.s.root.StatementPath(h.recipient, h.batches[0].ExportID, false)) {
		t.Fatal("the forged file is still in the real one's place")
	}
	// The real one, stored next, is applied.
	h.store(t, 1, h.phone)
	if out := h.apply(t); out.Applied != 1 || h.watermark(t) != h.batches[0].LastRevision {
		t.Fatalf("real: %+v", out)
	}
}

func TestAnAcknowledgementWaitsForTheOneBefore(t *testing.T) {
	h := newDeliveryHarness(t)
	h.store(t, 2, h.phone)
	if out := h.apply(t); out.Applied != 0 || out.Waiting != 1 {
		t.Fatalf("%+v", out)
	}
	if !h.exists(h.s.root.StatementPath(h.recipient, h.batches[1].ExportID, false)) {
		t.Fatal("a waiting acknowledgement was deleted")
	}
	h.store(t, 1, h.phone)
	if out := h.apply(t); out.Applied != 2 {
		t.Fatalf("%+v", out)
	}
}

func TestStatementsSurviveACrashBetweenSteps(t *testing.T) {
	// The steps in order: the commit, the manifest, the stored statements, the batch files.
	for _, point := range []string{"statements.commit", "manifest.renamed", "statement.removed", "batch.removed"} {
		t.Run(point, func(t *testing.T) {
			h := newDeliveryHarness(t)
			h.store(t, 1, h.phone)
			h.store(t, 2, h.phone)
			restore := durable.SetHooks(durable.Hooks{Point: func(name string) error {
				if name == point {
					return durable.ErrCrash
				}
				return nil
			}})
			_, err := h.s.applyStatements(context.Background(), h.now)
			restore()
			if !durable.IsCrash(err) {
				t.Fatalf("no crash at %s: %v", point, err)
			}
			// The next open does it again.
			h.apply(t)
			if w := h.watermark(t); w != h.batches[1].LastRevision {
				t.Fatalf("watermark %d", w)
			}
			got, m := h.manifest(t)
			if m.Version != 2 || len(m.Batches) != 1 {
				t.Fatalf("manifest version %d, %d listed", m.Version, len(m.Batches))
			}
			key, err := state.ReadSigningKey(context.Background(), h.s.DB().DB)
			if err != nil {
				t.Fatal(err)
			}
			want, err := outbox.Manifest(context.Background(), h.s.DB(), h.s.ConnectorID(), h.recipient)
			if err != nil || !bytes.Equal(got, want.Signed(key)) {
				t.Fatalf("the manifest on disk is not the database's: %v", err)
			}
			entries, _ := os.ReadDir(h.s.root.OutboxDir(h.recipient))
			if len(entries) != 2 {
				t.Fatalf("%d files, want batch 3 and the manifest", len(entries))
			}
		})
	}
}

func TestAStatementForAnotherDeliveryIsUnusable(t *testing.T) {
	h := newDeliveryHarness(t)
	b := h.batches[0]
	body := protooutbox.AckBody(wire.NewUUID(), b.ExportID, 1)
	message := wire.PhoneMessage(wire.OpAck, h.s.ConnectorID().String(), h.recipient.String(), "", body)
	if err := os.WriteFile(h.s.root.StatementPath(h.recipient, b.ExportID, false),
		protooutbox.EncodeStored(h.phone.sign(t, message), body), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := h.apply(t); out.Unusable != 1 || out.Applied != 0 || h.watermark(t) != 0 {
		t.Fatalf("%+v", out)
	}
}
