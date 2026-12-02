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
