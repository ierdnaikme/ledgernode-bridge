//go:build fakebank

package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
	"github.com/ierdnaikme/ledgernode-bridge/internal/fakebank"
	"github.com/ierdnaikme/ledgernode-bridge/internal/outbox"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	protooutbox "github.com/ierdnaikme/ledgernode-bridge/internal/proto/outbox"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

const testBridgeVersion = "1.0.0"

// buildHarness is a sync harness whose phone's recipient private key the test holds.
type buildHarness struct {
	*syncHarness
	recipientPrivate []byte
	bankPublic       ed25519.PublicKey
}

func newBuildHarness(t *testing.T, scenario fakebank.Scenario) *buildHarness {
	t.Helper()
	h := newSyncHarness(t, scenario, fakebank.EnableBanking)
	public, private := wire.DeriveP256(random(t, 32))
	exec(t, h.s, `UPDATE pairing SET recipient_key = x'`+hex.EncodeToString(public)+`'`)
	// The harness's phone was paired with a manifest of its own; this test starts before the first.
	exec(t, h.s, `UPDATE pairing_outbox SET manifest_version = 0`)
	if err := os.Remove(h.s.root.ManifestPath(h.recipient)); err != nil {
		t.Fatal(err)
	}
	key, err := state.ReadSigningKey(context.Background(), h.s.DB().DB)
	if err != nil {
		t.Fatal(err)
	}
	return &buildHarness{syncHarness: h, recipientPrivate: private, bankPublic: key.Public().(ed25519.PublicKey)}
}

func (h *buildHarness) build(t *testing.T) BuildOutcome {
	t.Helper()
	out, err := h.s.Build(context.Background(), h.recipient, testBridgeVersion, h.now)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (h *buildHarness) manifest(t *testing.T) ([]byte, *protooutbox.Manifest) {
	t.Helper()
	signed, err := os.ReadFile(h.s.root.ManifestPath(h.recipient))
	if err != nil {
		t.Fatal(err)
	}
	m, _, err := protooutbox.OpenManifest(h.bankPublic, signed)
	if err != nil {
		t.Fatal(err)
	}
	return signed, m
}

func TestBuildWritesBatchesThenTheManifest(t *testing.T) {
	h := newBuildHarness(t, fakebank.Small)
	if out := h.fetch(t); out.Class != api.None {
		t.Fatal(out.Class)
	}
	out := h.build(t)
	if !out.Built || out.Cut.Batches != 1 || out.Cut.Rows != 5 {
		t.Fatalf("%+v", out)
	}
	_, m := h.manifest(t)
	if m.Version != 1 || m.DeliveryID != out.Delivery || m.BatchCount != 1 || len(m.Batches) != 1 ||
		m.ConnectorID != h.s.ConnectorID() || m.RecipientID != h.recipient {
		t.Fatalf("manifest %+v", m)
	}
	listed := m.Batches[0]
	file, err := os.ReadFile(h.s.root.BatchPath(h.recipient, listed.ExportID))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(file)
	if uint64(len(file)) != listed.Size || !bytes.Equal(sum[:], listed.SHA256) {
		t.Fatal("the manifest's size or digest is not the file's")
	}
	// The phone opens it with its recipient key and the pinned bank-data key.
	opened, err := envelope.Open(file, h.recipientPrivate, h.bankPublic,
		envelope.OpenOptions{ExpectedConnectorID: h.s.ConnectorID(), Now: h.now})
	if err != nil {
		t.Fatal(err)
	}
	if wire.UUID(opened.Header.ExportID) != listed.ExportID {
		t.Fatal("the file's export id is not the listed one")
	}
	d, err := outbox.Get(context.Background(), h.s.DB(), out.Delivery)
	if err != nil || d.State != outbox.Open {
		t.Fatalf("delivery %v, %v", d.State, err)
	}
}

func TestManifestIsMadeFromTheDatabaseAlone(t *testing.T) {
	h := newBuildHarness(t, fakebank.History25k)
	h.fetch(t)
	if out := h.build(t); out.Cut.Batches != 3 {
		t.Fatalf("%+v", out)
	}
	ctx := context.Background()
	first, m := h.manifest(t)
	if len(m.Batches) != 3 {
		t.Fatalf("%d batches listed", len(m.Batches))
	}
	write := func() error {
		key, err := state.ReadSigningKey(ctx, h.s.DB().DB)
		if err != nil {
			return err
		}
		return outbox.WriteManifest(ctx, h.s.DB(), h.s.root, h.s.ConnectorID(), h.recipient, key)
	}
	// The same state gives the same bytes; a deleted manifest comes back byte for byte.
	if err := write(); err != nil {
		t.Fatal(err)
	}
	again, _ := h.manifest(t)
	if err := os.Remove(h.s.root.ManifestPath(h.recipient)); err != nil {
		t.Fatal(err)
	}
	if err := write(); err != nil {
		t.Fatal(err)
	}
	restored, _ := h.manifest(t)
	if !bytes.Equal(first, again) || !bytes.Equal(first, restored) {
		t.Fatal("the same state gave other bytes")
	}

	// Control: an acknowledged batch changes what waits, and so the bytes.
	if err := outbox.Acknowledge(ctx, h.s.DB(), m.DeliveryID, 1, h.now); err != nil {
		t.Fatal(err)
	}
	exec(t, h.s, `UPDATE pairing_outbox SET manifest_version = manifest_version + 1`)
	if err := write(); err != nil {
		t.Fatal(err)
	}
	changed, m := h.manifest(t)
	if bytes.Equal(first, changed) || len(m.Batches) != 2 || m.Batches[0].Number != 2 || m.BatchCount != 3 {
		t.Fatalf("after an acknowledgement: %d listed", len(m.Batches))
	}
}

func TestBuildWithoutNewRowsLeavesTheManifest(t *testing.T) {
	h := newBuildHarness(t, fakebank.Small)
	h.fetch(t)
	h.build(t)
	ctx := context.Background()
	_, m := h.manifest(t)
	for n := range m.BatchCount {
		if err := outbox.Acknowledge(ctx, h.s.DB(), m.DeliveryID, int(n+1), h.now); err != nil {
			t.Fatal(err)
		}
	}
	// What the vault writes after applying the acknowledgement.
	key, err := state.ReadSigningKey(ctx, h.s.DB().DB)
	if err != nil {
		t.Fatal(err)
	}
	exec(t, h.s, `UPDATE pairing_outbox SET manifest_version = manifest_version + 1`)
	if err := outbox.WriteManifest(ctx, h.s.DB(), h.s.root, h.s.ConnectorID(), h.recipient, key); err != nil {
		t.Fatal(err)
	}
	before, settled := h.manifest(t)
	if settled.Version != 2 || !settled.DeliveryID.IsZero() {
		t.Fatalf("settled: %+v", settled)
	}

	// A second fetch finds the same rows: nothing new, no delivery, the manifest as it was.
	h.now = h.now.Add(2 * time.Hour)
	h.fetch(t)
	if out := h.build(t); out.Built {
		t.Fatalf("a build without new rows: %+v", out)
	}
	after, m := h.manifest(t)
	if !bytes.Equal(before, after) || m.Version != 2 {
		t.Fatal("a build without new rows changed the manifest")
	}
	if n := count(t, h.s, `SELECT count(*) FROM deliveries WHERE state IN ('building', 'open')`); n != 0 {
		t.Fatalf("%d live deliveries", n)
	}

	// Control: a new row makes a delivery and raises the version.
	exec(t, h.s, `UPDATE transactions SET change_revision = change_revision + 100 WHERE change_revision = 1`)
	exec(t, h.s, `UPDATE transaction_revision_state SET last_revision = (SELECT max(change_revision) FROM transactions)`)
	if out := h.build(t); !out.Built {
		t.Fatal("a new row made no delivery")
	}
	if _, m := h.manifest(t); m.Version != 3 {
		t.Fatalf("version %d", m.Version)
	}
}

func TestBuildBeforeTheFirstManifestHasNoFile(t *testing.T) {
	h := newBuildHarness(t, fakebank.Small)
	ctx := context.Background()
	key, err := state.ReadSigningKey(ctx, h.s.DB().DB)
	if err != nil {
		t.Fatal(err)
	}
	if err := outbox.WriteManifest(ctx, h.s.DB(), h.s.root, h.s.ConnectorID(), h.recipient, key); !errors.Is(err, outbox.ErrNoManifest) {
		t.Fatalf("before the first manifest: %v", err)
	}
	if _, err := os.Stat(h.s.root.ManifestPath(h.recipient)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a manifest was written before the first delivery")
	}
}

func TestAFailedBuildLeavesNothing(t *testing.T) {
	h := newBuildHarness(t, fakebank.History25k)
	h.fetch(t)
	// The second batch file fails to be renamed into place, as on a full disk.
	writes := 0
	failed := errors.New("no room")
	restore := durable.SetHooks(durable.Hooks{Point: func(name string) error {
		if name == "batch.renamed" {
			writes++
			if writes == 2 {
				return failed
			}
		}
		return nil
	}})
	_, err := h.s.Build(context.Background(), h.recipient, testBridgeVersion, h.now)
	restore()
	if !errors.Is(err, failed) {
		t.Fatalf("build: %v", err)
	}
	entries, err := os.ReadDir(h.s.root.OutboxDir(h.recipient))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("%d files left in the outbox", len(entries))
	}
	if n := count(t, h.s, `SELECT count(*) FROM deliveries WHERE state IN ('building', 'open')`); n != 0 {
		t.Fatalf("%d live deliveries", n)
	}
	// Control: the same build without the failure opens a delivery of three batches.
	if out := h.build(t); !out.Built || out.Cut.Batches != 3 {
		t.Fatalf("%+v", out)
	}
	if entries, _ := os.ReadDir(h.s.root.OutboxDir(h.recipient)); len(entries) != 4 {
		t.Fatalf("%d files, want three batches and the manifest", len(entries))
	}
}
