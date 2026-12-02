//go:build fakebank

package vault

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/fakebank"
	"github.com/ierdnaikme/ledgernode-bridge/internal/outbox"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// reopen closes the session and opens the vault again, as the next sync does.
func (h *syncHarness) reopen(t *testing.T) {
	t.Helper()
	root := h.s.root
	if err := h.s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	h.s = s
}

func TestAnOlderVaultBesideANewerOutboxIsARestoredCopy(t *testing.T) {
	for _, restore := range []bool{true, false} {
		ctx := context.Background()
		h := newBuildHarness(t, fakebank.Small)
		phone := newPhoneKey(t)
		exec(t, h.s, `UPDATE pairing SET signing_key = x'`+hex.EncodeToString(phone.public(t))+`'`)
		h.fetch(t)
		// A backup of the vault, taken before the delivery was built.
		if err := h.s.Close(); err != nil {
			t.Fatal(err)
		}
		older := filepath.Join(t.TempDir(), "older")
		copyTree(t, h.s.root.VaultDir(), older)
		h.reopen(t)
		out := h.build(t)
		batches, err := outbox.Batches(ctx, h.s.DB(), out.Delivery)
		if err != nil {
			t.Fatal(err)
		}
		d := &deliveryHarness{buildHarness: h, phone: phone, delivery: out.Delivery, batches: batches}
		d.store(t, 1, phone)
		if err := h.s.Close(); err != nil {
			t.Fatal(err)
		}
		if restore {
			// The backup is put back beside the newer outbox.
			if err := os.RemoveAll(h.s.root.VaultDir()); err != nil {
				t.Fatal(err)
			}
			copyTree(t, older, h.s.root.VaultDir())
		}
		s, err := open(t, h.s.root, testPassphrase)
		if err != nil {
			t.Fatal(err)
		}
		h.s = s
		if h.s.RestoredCopy() != restore {
			t.Fatalf("restored %v: the open says %v", restore, h.s.RestoredCopy())
		}
		stored := d.exists(h.s.root.StatementPath(h.recipient, batches[0].ExportID, false))
		if !restore {
			// Control: the same outbox beside its own database applies the acknowledgement.
			if stored || d.watermark(t) == 0 {
				t.Fatal("control: the acknowledgement was not applied")
			}
			continue
		}
		if !stored || d.watermark(t) != 0 {
			t.Fatal("an acknowledgement from the newer outbox was applied to the older database")
		}
		if _, m := h.manifest(t); m.Version != 1 {
			t.Fatalf("the newer manifest was written over: version %d", m.Version)
		}
		h.now = h.now.Add(6 * time.Hour)
		f := h.fetch(t)
		if f.Class != api.RestoredCopy || f.Contacted {
			t.Fatalf("fetch: %s, contacted %v", f.Class, f.Contacted)
		}
		if b, err := h.s.Build(ctx, h.recipient, testBridgeVersion, h.now); err != nil || b.Built {
			t.Fatalf("build: %+v, %v", b, err)
		}
	}
}

func TestRepairDeletesAHalfBuiltDelivery(t *testing.T) {
	h := newBuildHarness(t, fakebank.Small)
	h.fetch(t)
	ctx := context.Background()
	d, err := outbox.Begin(ctx, h.s.DB(), h.recipient, h.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := outbox.MakeDir(h.s.root, h.recipient); err != nil {
		t.Fatal(err)
	}
	stray := h.s.root.BatchPath(h.recipient, wire.NewUUID())
	oldTemp := filepath.Join(h.s.root.OutboxDir(h.recipient), durable.TempPrefix+"old")
	newTemp := filepath.Join(h.s.root.OutboxDir(h.recipient), durable.TempPrefix+"new")
	for _, p := range []string{stray, oldTemp, newTemp} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The open compares with its own clock: one temporary file is two hours old, one a minute.
	if err := os.Chtimes(oldTemp, testNow.Add(-2*time.Hour), testNow.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(newTemp, testNow.Add(-time.Minute), testNow.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	h.reopen(t)
	if _, err := outbox.Get(ctx, h.s.DB(), d.ID); err == nil {
		t.Fatal("the half-built delivery is still there")
	}
	if _, err := os.Stat(stray); err == nil {
		t.Fatal("the half-built delivery's file is still there")
	}
	if _, err := os.Stat(oldTemp); err == nil {
		t.Fatal("an old temporary file is still there")
	}
	if _, err := os.Stat(newTemp); err != nil {
		t.Fatal("a young temporary file, which front may be writing, was deleted")
	}
	// The next build makes the delivery.
	if out := h.build(t); !out.Built {
		t.Fatalf("%+v", out)
	}
}

func TestRepairWritesAMissingManifest(t *testing.T) {
	h := newDeliveryHarness(t)
	before, _ := h.manifest(t)
	if err := os.Remove(h.s.root.ManifestPath(h.recipient)); err != nil {
		t.Fatal(err)
	}
	h.reopen(t)
	after, _ := h.manifest(t)
	if !bytes.Equal(before, after) {
		t.Fatal("the manifest came back with other bytes")
	}
}

func TestRepairVoidsADeliveryWithAMissingOrDamagedFile(t *testing.T) {
	for _, tc := range []struct {
		name   string
		damage func(t *testing.T, path string)
		void   bool
	}{
		{"missing", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"one byte changed", func(t *testing.T, path string) {
			b, err := os.ReadFile(path) //nolint:gosec // the test's own outbox
			if err != nil {
				t.Fatal(err)
			}
			b[len(b)/2] ^= 1
			if err := os.WriteFile(path, b, 0o600); err != nil { //nolint:gosec // the test's own outbox
				t.Fatal(err)
			}
		}, true},
		{"cut short", func(t *testing.T, path string) {
			if err := os.Truncate(path, 100); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"intact (control)", func(*testing.T, string) {}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newDeliveryHarnessFor(t, fakebank.Small, 1)
			tc.damage(t, h.s.root.BatchPath(h.recipient, h.batches[0].ExportID))
			h.reopen(t)
			d, err := outbox.Get(context.Background(), h.s.DB(), h.delivery)
			if err != nil {
				t.Fatal(err)
			}
			_, m := h.manifest(t)
			if tc.void {
				if d.State != outbox.Void || !m.DeliveryID.IsZero() || m.Version != 2 {
					t.Fatalf("delivery %s, manifest %+v", d.State, m)
				}
				return
			}
			if d.State != outbox.Open || m.DeliveryID != h.delivery || m.Version != 1 {
				t.Fatalf("control: delivery %s, manifest version %d", d.State, m.Version)
			}
		})
	}
}
