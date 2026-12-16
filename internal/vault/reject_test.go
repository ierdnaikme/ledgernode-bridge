//go:build fakebank

package vault

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
	"github.com/ierdnaikme/ledgernode-bridge/internal/fakebank"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/outbox"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	protooutbox "github.com/ierdnaikme/ledgernode-bridge/internal/proto/outbox"
	"github.com/ierdnaikme/ledgernode-bridge/internal/version"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

const testAppVersion = "1.0.0 (100)"

// storeReject writes what front stores for the phone's reject of batch n.
func (h *deliveryHarness) storeReject(t *testing.T, n int, accounts, rows []string) {
	t.Helper()
	slices.Sort(accounts)
	slices.Sort(rows)
	b := h.batches[n-1]
	body := protooutbox.RejectBody(testAppVersion, h.delivery, b.ExportID, uint64(n), //nolint:gosec // 1 to 3
		"decode.account_name_empty", accounts, rows)
	message := wire.PhoneMessage(wire.OpReject, h.s.ConnectorID().String(), h.recipient.String(), "", body)
	if err := os.WriteFile(h.s.root.StatementPath(h.recipient, b.ExportID, true),
		protooutbox.EncodeStored(h.phone.sign(t, message), body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h *deliveryHarness) gate(t *testing.T) *gate.Gate {
	t.Helper()
	g, err := gate.ReadFile(h.s.root, h.s.Generation())
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func (h *deliveryHarness) accountKey(t *testing.T) string {
	t.Helper()
	var key []byte
	if err := h.s.DB().QueryRowContext(context.Background(), `SELECT source_account_key FROM bank_accounts`).Scan(&key); err != nil {
		t.Fatal(err)
	}
	return envelope.FormatUUID([16]byte(key))
}

// digestAt is the digest the phone received for the row with the change revision given.
func (h *deliveryHarness) digestAt(t *testing.T, revision int64) string {
	t.Helper()
	var d string
	if err := h.s.DB().QueryRowContext(context.Background(),
		`SELECT source_content_digest FROM transactions WHERE change_revision = ?`, revision).Scan(&d); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestARejectNamingAnAccountLeavesItOut(t *testing.T) {
	h := newDeliveryHarnessFor(t, fakebank.EmptyAccountName, 1)
	h.storeReject(t, 1, []string{h.accountKey(t)}, []string{})
	out := h.apply(t)
	if !out.Rejected || out.Reject.Accounts != 1 || out.Reject.Paused {
		t.Fatalf("%+v", out)
	}
	d, err := outbox.Get(context.Background(), h.s.DB(), h.delivery)
	if err != nil || d.State != outbox.Void {
		t.Fatalf("the delivery is %s, %v", d.State, err)
	}
	_, m := h.manifest(t)
	if !m.DeliveryID.IsZero() || m.Version != 2 {
		t.Fatalf("manifest %+v", m)
	}
	if g := h.gate(t); !g.RowsLeftOut || g.BuildsPaused {
		t.Fatalf("gate: rows left out %v, builds paused %v", g.RowsLeftOut, g.BuildsPaused)
	}
	if entries, _ := os.ReadDir(h.s.root.OutboxDir(h.recipient)); len(entries) != 1 {
		t.Fatalf("%d files, want the manifest alone", len(entries))
	}
	// The next build leaves the account out: its rows are all there is, so nothing is built, and
	// the gate still says rows are left out.
	if out := h.build(t); out.Built {
		t.Fatalf("a build with the account left out: %+v", out)
	}
	if !h.gate(t).RowsLeftOut {
		t.Fatal("the gate no longer says rows are left out")
	}
	// The same app version ends nothing; a new one ends it, and the rows come again.
	if ended, err := h.s.EndLeftOut(context.Background(), version.Bridge, testAppVersion); err != nil || ended.Accounts != 0 {
		t.Fatalf("the same versions: %+v, %v", ended, err)
	}
	ended, err := h.s.EndLeftOut(context.Background(), version.Bridge, "1.0.1 (101)")
	if err != nil || ended.Accounts != 1 || ended.Renumbered != 5 {
		t.Fatalf("a new app version: %+v, %v", ended, err)
	}
	if h.gate(t).RowsLeftOut {
		t.Fatal("the gate still says rows are left out")
	}
	if out := h.build(t); !out.Built || out.Cut.Rows != 5 {
		t.Fatalf("after the end: %+v", out)
	}
}

func TestARejectAfterAnAcknowledgementVoidsTheRest(t *testing.T) {
	h := newDeliveryHarness(t)
	h.store(t, 1, h.phone)
	h.storeReject(t, 2, []string{}, []string{h.digestAt(t, h.batches[1].FirstRevision)})
	out := h.apply(t)
	if out.Applied != 1 || !out.Rejected || out.Reject.Rows != 1 {
		t.Fatalf("%+v", out)
	}
	if w := h.watermark(t); w != h.batches[0].LastRevision {
		t.Fatalf("watermark %d, want the end of batch 1", w)
	}
	if entries, _ := os.ReadDir(h.s.root.OutboxDir(h.recipient)); len(entries) != 1 {
		t.Fatalf("%d files, want the manifest alone", len(entries))
	}
	// The next delivery starts after batch 1 and leaves the named row out.
	out2 := h.build(t)
	if !out2.Built || out2.Cut.Rows != 25_000-10_000-1 {
		t.Fatalf("next delivery: %+v", out2)
	}
}

func TestARejectWaitsForTheAcknowledgementBefore(t *testing.T) {
	h := newDeliveryHarness(t)
	h.storeReject(t, 2, []string{h.accountKey(t)}, []string{})
	if out := h.apply(t); out.Rejected || out.Waiting != 1 {
		t.Fatalf("%+v", out)
	}
	if !h.exists(h.s.root.StatementPath(h.recipient, h.batches[1].ExportID, true)) {
		t.Fatal("a waiting reject was deleted")
	}
	h.store(t, 1, h.phone)
	if out := h.apply(t); !out.Rejected || out.Applied != 1 {
		t.Fatalf("%+v", out)
	}
}

func TestAnUnnamedRejectPausesBuilds(t *testing.T) {
	h := newDeliveryHarnessFor(t, fakebank.Small, 1)
	// Names Bridge doesn't know count as unnamed.
	h.storeReject(t, 1, []string{wire.NewUUID().String()}, []string{"00" + h.digestAt(t, 1)[2:]})
	out := h.apply(t)
	if !out.Rejected || !out.Reject.Paused {
		t.Fatalf("%+v", out)
	}
	if g := h.gate(t); !g.BuildsPaused {
		t.Fatal("the gate does not say builds are paused")
	}
	for i := range 3 {
		h.now = h.now.Add(7 * time.Hour)
		if f := h.fetch(t); f.Class != api.BuildsPaused || f.Contacted {
			t.Fatalf("sync %d: %s, contacted %v", i+1, f.Class, f.Contacted)
		}
		if b := h.build(t); b.Built {
			t.Fatalf("sync %d built a delivery", i+1)
		}
	}
	if calls := h.bank.Calls(fakebank.AccountUID); calls != 1 {
		t.Fatalf("the bank was asked %d times, want only the first sync's", calls)
	}
	// A new Bridge version ends it; the rows of the void delivery come again.
	ended, err := h.s.EndLeftOut(context.Background(), "9.9.9", testAppVersion)
	if err != nil || !ended.Paused || h.gate(t).BuildsPaused {
		t.Fatalf("%+v, %v", ended, err)
	}
	if b := h.build(t); !b.Built || b.Cut.Rows != 5 {
		t.Fatalf("after the end: %+v", b)
	}
}

func TestEndedRowsAreNumberedAgain(t *testing.T) {
	for _, renumber := range []bool{true, false} {
		h := newDeliveryHarnessFor(t, fakebank.Small, 1)
		named := h.digestAt(t, 3)
		h.storeReject(t, 1, []string{}, []string{named})
		if out := h.apply(t); out.Reject.Rows != 1 {
			t.Fatalf("%+v", out)
		}
		// The next delivery carries the other four, and the phone acknowledges it: the watermark
		// passes the named row.
		next := h.build(t)
		if next.Cut.Rows != 4 {
			t.Fatalf("next delivery: %+v", next)
		}
		h.delivery = next.Delivery
		h.batches, _ = outbox.Batches(context.Background(), h.s.DB(), next.Delivery)
		h.store(t, 1, h.phone)
		h.apply(t)
		if h.watermark(t) != 5 {
			t.Fatalf("watermark %d", h.watermark(t))
		}
		if renumber {
			if _, err := h.s.EndLeftOut(context.Background(), version.Bridge, "1.0.1 (101)"); err != nil {
				t.Fatal(err)
			}
		} else {
			// Control: the state ends without new change numbers.
			exec(t, h.s, `DELETE FROM left_out_rows`)
		}
		out := h.build(t)
		if renumber && (!out.Built || out.Cut.Rows != 1) {
			t.Fatalf("the named row did not come again: %+v", out)
		}
		if !renumber && out.Built {
			t.Fatalf("control: %+v", out)
		}
	}
}
