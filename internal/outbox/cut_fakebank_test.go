//go:build fakebank

package outbox

import (
	"context"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/fakebank"
	"github.com/ierdnaikme/ledgernode-bridge/internal/fetch"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

func TestCutAHistoryOf25kRowsIntoThreeBatches(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	bank, err := fakebank.New(fakebank.History25k, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fakebank.Install(ctx, db, fakebank.History25k, fakebank.EnableBanking, testNow); err != nil {
		t.Fatal(err)
	}
	service := fetch.NewService(db, bank.EnableBanking(), fetch.Config{GoCardless: bank.GoCardless(), Now: func() time.Time { return testNow }})
	if _, err := service.PhoneFetch(ctx, testNow.Add(api.ProcessingLimit)); err != nil {
		t.Fatal(err)
	}
	var stored, last int64
	if err := db.QueryRowContext(ctx, `SELECT count(*), max(change_revision) FROM transactions`).Scan(&stored, &last); err != nil {
		t.Fatal(err)
	}
	if stored != 25_000 {
		t.Fatalf("the fetch stored %d rows", stored)
	}

	c := &cutDB{t: t, db: db, recipient: wire.NewUUID()}
	run(t, db, `INSERT INTO pairing_outbox(recipient_id, manifest_version, watermark) VALUES (?, 1, 0)`, c.recipient.Bytes())
	batches, result, err := c.cut(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 3 || result.Rows != 25_000 || result.Overlap != 0 || result.Remaining {
		t.Fatalf("%d batches, %v", len(batches), result)
	}
	checkContiguous(t, batches, 0, last)
	for _, b := range batches {
		t.Logf("batch %d: %d rows, revisions %d to %d", b.Number, b.RowCount, b.FirstRevision, b.LastRevision)
	}
}

func TestCutCarriesContextForUnreferencedEqualRows(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	bank, err := fakebank.New(fakebank.UnreferencedEqual, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fakebank.Install(ctx, db, fakebank.UnreferencedEqual, fakebank.EnableBanking, testNow); err != nil {
		t.Fatal(err)
	}
	service := fetch.NewService(db, bank.EnableBanking(), fetch.Config{GoCardless: bank.GoCardless(), Now: func() time.Time { return testNow }})
	if _, err := service.PhoneFetch(ctx, testNow.Add(api.ProcessingLimit)); err != nil {
		t.Fatal(err)
	}
	// The four equal rows have one content, so one digest; they differ in their change revision.
	var equal []int64
	var digest string
	rows, err := db.QueryContext(ctx, `SELECT change_revision, source_content_digest FROM transactions
        WHERE entry_reference IS NULL ORDER BY change_revision`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var revision int64
		if err := rows.Scan(&revision, &digest); err != nil {
			t.Fatal(err)
		}
		equal = append(equal, revision)
	}
	_ = rows.Close()
	if len(equal) != 4 {
		t.Fatalf("%d rows without a reference", len(equal))
	}

	c := &cutDB{t: t, db: db, recipient: wire.NewUUID()}
	run(t, db, `INSERT INTO pairing_outbox(recipient_id, manifest_version, watermark) VALUES (?, 1, 0)`, c.recipient.Bytes())
	batches, result, err := c.cut(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 3 || result.Rows != 25_000 || result.Context != 2+3 {
		t.Fatalf("%d batches, %v", len(batches), result)
	}
	// Two equal rows are new in batch 1, one in batch 2 (two context rows), one in batch 3 (three).
	spread := map[int]bool{}
	for _, b := range batches {
		// The batch carries every equal row up to its last new one: those before it as context.
		upTo := 0
		for i, revision := range equal {
			if revision >= b.FirstRevision && revision <= b.LastRevision {
				upTo = i + 1
				spread[b.Number] = true
			}
		}
		if n := countOf(b.digests, digest); n != upTo {
			t.Fatalf("batch %d carries %d equal rows, want %d", b.Number, n, upTo)
		}
	}
	if len(spread) != 3 {
		t.Fatalf("the equal rows are new in %d batches, want 3", len(spread))
	}
	checkContiguous(t, batches, 0, 25_000, digest)
}

func countOf(list []string, s string) int {
	n := 0
	for _, x := range list {
		if x == s {
			n++
		}
	}
	return n
}
