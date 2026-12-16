package outbox

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/state/statetest"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

var testNow = time.Unix(1_800_000_000, 0).UTC()

func openDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := statetest.Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func run(t *testing.T, db DB, q string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// paired adds a pairing's outbox row and sets the database's last change revision.
func paired(t *testing.T, db DB, lastRevision int64) wire.UUID {
	t.Helper()
	r := wire.NewUUID()
	run(t, db, `INSERT INTO pairing_outbox(recipient_id, manifest_version, watermark) VALUES (?, 1, 0)`, r.Bytes())
	run(t, db, `UPDATE transaction_revision_state SET last_revision = ?`, lastRevision)
	return r
}

func batchesFor(d Delivery, n int) []Batch {
	out := make([]Batch, n)
	span := (d.ToRevision - d.FromRevision) / int64(n)
	for i := range out {
		first := d.FromRevision + int64(i)*span + 1
		last := first + span - 1
		if i == n-1 {
			last = d.ToRevision
		}
		out[i] = Batch{ExportID: wire.NewUUID(), Number: i + 1, Size: 300, RowCount: int(last - first + 1),
			FirstRevision: first, LastRevision: last}
	}
	return out
}

func state(t *testing.T, db DB, id wire.UUID) State {
	t.Helper()
	d, err := Get(context.Background(), db, id)
	if err != nil {
		t.Fatal(err)
	}
	return d.State
}

func TestNoDeliveryWithoutNewRows(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	r := paired(t, db, 0)
	if _, err := Begin(ctx, db, r, testNow); !errors.Is(err, ErrNoNewRows) {
		t.Fatalf("no rows: %v", err)
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM deliveries`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d deliveries, %v", n, err)
	}
	// Control: one new row makes one.
	run(t, db, `UPDATE transaction_revision_state SET last_revision = 1`)
	d, err := Begin(ctx, db, r, testNow)
	if err != nil || d.State != Building || d.FromRevision != 0 || d.ToRevision != 1 {
		t.Fatalf("one row: %+v, %v", d, err)
	}
	// Rows at or below the watermark are not new.
	if err := MarkOpen(ctx, db, d.ID, batchesFor(d, 1)); err != nil {
		t.Fatal(err)
	}
	if err := Acknowledge(ctx, db, d.ID, 1, testNow); err != nil {
		t.Fatal(err)
	}
	if _, err := Begin(ctx, db, r, testNow); !errors.Is(err, ErrNoNewRows) {
		t.Fatalf("after the acknowledgement: %v", err)
	}
	if _, err := Begin(ctx, db, wire.NewUUID(), testNow); !errors.Is(err, ErrNotPaired) {
		t.Fatalf("an unknown recipient: %v", err)
	}
}

func TestOneLiveDeliveryPerPairing(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	r := paired(t, db, 10)
	d, err := Begin(ctx, db, r, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Begin(ctx, db, r, testNow); !errors.Is(err, ErrLive) {
		t.Fatalf("a second while building: %v", err)
	}
	// The index refuses a second live row whatever the code does.
	insert := `INSERT INTO deliveries(delivery_id, recipient_id, state, created_at, batch_count, from_revision, to_revision)
        VALUES (?, ?, ?, 0, 1, 0, 1)`
	if _, err := db.ExecContext(ctx, insert, wire.NewUUID().Bytes(), r.Bytes(), "open"); err == nil {
		t.Fatal("the index took a second live delivery")
	}
	// Controls: another pairing may have its own, and ended deliveries don't count.
	if _, err := db.ExecContext(ctx, insert, wire.NewUUID().Bytes(), wire.NewUUID().Bytes(), "open"); err != nil {
		t.Fatalf("another pairing's delivery: %v", err)
	}
	run(t, db, `INSERT INTO deliveries(delivery_id, recipient_id, state, created_at, ended_at, batch_count, from_revision, to_revision)
        VALUES (?, ?, 'void', 0, 0, 1, 0, 1)`, wire.NewUUID().Bytes(), r.Bytes())

	if err := MarkOpen(ctx, db, d.ID, batchesFor(d, 2)); err != nil {
		t.Fatal(err)
	}
	if _, err := Begin(ctx, db, r, testNow); !errors.Is(err, ErrLive) {
		t.Fatalf("a second while open: %v", err)
	}
	if err := MarkVoid(ctx, db, d.ID, testNow); err != nil {
		t.Fatal(err)
	}
	if _, err := Begin(ctx, db, r, testNow); err != nil {
		t.Fatalf("after the void: %v", err)
	}
}

func TestOpenThenSettledInOrder(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	r := paired(t, db, 30)
	d, err := Begin(ctx, db, r, testNow)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]Batch{nil, batchesFor(d, 3)[1:], {batchesFor(d, 3)[0], batchesFor(d, 3)[2]}, make([]Batch, MaxBatches+1)} {
		if err := MarkOpen(ctx, db, d.ID, bad); !errors.Is(err, ErrBatches) {
			t.Fatalf("batches %d: %v", len(bad), err)
		}
	}
	if state(t, db, d.ID) != Building {
		t.Fatal("refused batches changed the state")
	}
	batches := batchesFor(d, 3)
	if err := MarkOpen(ctx, db, d.ID, batches); err != nil {
		t.Fatal(err)
	}
	if err := MarkOpen(ctx, db, d.ID, batches); !errors.Is(err, ErrTransition) {
		t.Fatalf("opened twice: %v", err)
	}
	if err := Acknowledge(ctx, db, d.ID, 2, testNow); !errors.Is(err, ErrTransition) {
		t.Fatalf("batch 2 before batch 1: %v", err)
	}
	for i, b := range batches {
		at := testNow.Add(time.Duration(i+1) * time.Minute)
		if err := Acknowledge(ctx, db, d.ID, b.Number, at); err != nil {
			t.Fatal(err)
		}
		w, err := Watermark(ctx, db, r)
		if err != nil || w != b.LastRevision {
			t.Fatalf("after batch %d: watermark %d, %v", b.Number, w, err)
		}
		got, err := Get(ctx, db, d.ID)
		if err != nil || !got.LastAckAt.Equal(at) {
			t.Fatalf("last acknowledgement %v, %v", got.LastAckAt, err)
		}
		want := Open
		if b.Number == len(batches) {
			want = Settled
		}
		if got.State != want {
			t.Fatalf("after batch %d: %s", b.Number, got.State)
		}
	}
	// Applying an acknowledgement twice changes nothing.
	if err := Acknowledge(ctx, db, d.ID, 1, testNow.Add(time.Hour)); err != nil {
		t.Fatalf("a repeat: %v", err)
	}
	if got, _ := Get(ctx, db, d.ID); got.State != Settled || got.EndedAt.IsZero() {
		t.Fatalf("after a repeat: %+v", got)
	}
	if err := MarkVoid(ctx, db, d.ID, testNow); !errors.Is(err, ErrTransition) {
		t.Fatalf("voided a settled delivery: %v", err)
	}
}

func TestVoidAndDiscard(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	r := paired(t, db, 5)

	// A build that was killed: the building delivery is deleted, its batches with it.
	d, err := Begin(ctx, db, r, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := Discard(ctx, db, d.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := Get(ctx, db, d.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("a discarded delivery remains: %v", err)
	}

	// A building delivery has no batches, so nothing to void: it is discarded instead.
	d, err = Begin(ctx, db, r, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := MarkVoid(ctx, db, d.ID, testNow); !errors.Is(err, ErrTransition) || state(t, db, d.ID) != Building {
		t.Fatalf("void while building: %v", err)
	}
	if err := Discard(ctx, db, d.ID); err != nil {
		t.Fatal(err)
	}

	// A reject, a revoke or damaged files void an open one.
	d, err = Begin(ctx, db, r, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := MarkOpen(ctx, db, d.ID, batchesFor(d, 2)); err != nil {
		t.Fatal(err)
	}
	if err := Discard(ctx, db, d.ID); !errors.Is(err, ErrTransition) {
		t.Fatalf("discarded an open delivery: %v", err)
	}
	if err := Acknowledge(ctx, db, d.ID, 1, testNow); err != nil {
		t.Fatal(err)
	}
	if err := MarkVoid(ctx, db, d.ID, testNow); err != nil || state(t, db, d.ID) != Void {
		t.Fatalf("void while open: %v", err)
	}
	if err := Acknowledge(ctx, db, d.ID, 2, testNow); !errors.Is(err, ErrTransition) {
		t.Fatalf("acknowledged a batch of a void delivery: %v", err)
	}
	// A void delivery leaves the watermark at the end of the last acknowledged batch.
	b, err := Batches(ctx, db, d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if w, _ := Watermark(ctx, db, r); w != b[0].LastRevision {
		t.Fatalf("watermark %d, want %d", w, b[0].LastRevision)
	}
	if err := MarkVoid(ctx, db, d.ID, testNow); !errors.Is(err, ErrTransition) {
		t.Fatalf("voided twice: %v", err)
	}
}

func TestOpenDeliveryExpiresAfterThirtyDays(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	r := paired(t, db, 4)
	d, err := Begin(ctx, db, r, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := MarkOpen(ctx, db, d.ID, batchesFor(d, 2)); err != nil {
		t.Fatal(err)
	}
	// From creation while nothing was acknowledged.
	if ids, err := ExpireOpen(ctx, db, testNow.Add(VoidAfter-time.Second)); err != nil || len(ids) != 0 {
		t.Fatalf("a second early: %v, %v", ids, err)
	}
	// An acknowledgement on day 10 restarts the clock.
	acked := testNow.Add(10 * 24 * time.Hour)
	if err := Acknowledge(ctx, db, d.ID, 1, acked); err != nil {
		t.Fatal(err)
	}
	if ids, err := ExpireOpen(ctx, db, testNow.Add(VoidAfter)); err != nil || len(ids) != 0 {
		t.Fatalf("thirty days after creation but not after the acknowledgement: %v, %v", ids, err)
	}
	if ids, err := ExpireOpen(ctx, db, acked.Add(VoidAfter-time.Second)); err != nil || len(ids) != 0 {
		t.Fatalf("a second early after the acknowledgement: %v, %v", ids, err)
	}
	ids, err := ExpireOpen(ctx, db, acked.Add(VoidAfter))
	if err != nil || len(ids) != 1 || ids[0] != d.ID || state(t, db, d.ID) != Void {
		t.Fatalf("thirty days after the acknowledgement: %v, %v", ids, err)
	}

	// Without any acknowledgement, thirty days after creation.
	e, err := Begin(ctx, db, r, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := MarkOpen(ctx, db, e.ID, batchesFor(e, 1)); err != nil {
		t.Fatal(err)
	}
	if ids, err := ExpireOpen(ctx, db, testNow.Add(VoidAfter)); err != nil || len(ids) != 1 || ids[0] != e.ID {
		t.Fatalf("thirty days after creation: %v, %v", ids, err)
	}
}
