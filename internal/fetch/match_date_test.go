package fetch

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
)

// matchRow is what the tests read back about one stored row's match date and revision.
type matchRow struct {
	MatchDate     sql.NullString
	Revision      int64
	LastChangedAt int64
	Digest        string
}

func readMatchRow(t testing.TB, harness *fetchTest, key [16]byte) matchRow {
	t.Helper()
	var row matchRow
	if err := harness.database.QueryRowContext(context.Background(), `
		SELECT transaction_date, change_revision, last_changed_at, source_content_digest
		FROM transactions WHERE source_account_key = ?`, key[:],
	).Scan(&row.MatchDate, &row.Revision, &row.LastChangedAt, &row.Digest); err != nil {
		t.Fatal(err)
	}

	return row
}

func withTransactionDate(transaction eb.Transaction, date string) eb.Transaction {
	transaction.TransactionDate = date

	return transaction
}

func TestMatchDateIsStoredOnlyWhenItIsARealDate(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	harness.source.transactions["uid-1"] = []eb.Transaction{
		withTransactionDate(bookedTransaction("REF-OK", "1.00"), "2026-08-05"),
		withTransactionDate(bookedTransaction("REF-BAD", "2.00"), "2026-02-31"),
		withTransactionDate(bookedTransaction("REF-JUNK", "3.00"), "05/08/2026"),
		bookedTransaction("REF-NONE", "4.00"),
	}

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil || result.Inserted != 4 || result.Unusable != 0 {
		t.Fatalf("result = %+v, %v", result, err)
	}

	got := map[string]sql.NullString{}
	rows, err := harness.database.QueryContext(context.Background(),
		"SELECT identity, transaction_date FROM transactions WHERE source_account_key = ?", key[:])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var identity string
		var date sql.NullString
		if err := rows.Scan(&identity, &date); err != nil {
			t.Fatal(err)
		}
		got[identity] = date
	}
	want := map[string]sql.NullString{
		"REF-OK":   {String: "2026-08-05", Valid: true},
		"REF-BAD":  {},
		"REF-JUNK": {},
		"REF-NONE": {},
	}
	for identity, expected := range want {
		if got[identity] != expected {
			t.Errorf("%s transaction_date = %+v, want %+v", identity, got[identity], expected)
		}
	}
}

func TestMatchDateNeverChangesTheDigest(t *testing.T) {
	t.Parallel()
	plain := bookedTransaction("REF-1", "12.34")
	dated := withTransactionDate(plain, "2026-08-05")
	left, err := normalize(testAccountKey, testBankName, plain)
	if err != nil {
		t.Fatal(err)
	}
	right, err := normalize(testAccountKey, testBankName, dated)
	if err != nil {
		t.Fatal(err)
	}
	leftDigest, _ := left.Digest()
	rightDigest, _ := right.Digest()
	if leftDigest != rightDigest {
		t.Fatalf("the match date changed the digest: %s != %s", leftDigest, rightDigest)
	}
}

func TestBackfillingTheMatchDateOnAnUnchangedRowIsNotAChange(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	harness.source.transactions["uid-1"] = []eb.Transaction{bookedTransaction("REF-1", "12.34")}
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	before := readMatchRow(t, harness, key)
	if before.MatchDate.Valid {
		t.Fatalf("a row without a match date stored %+v", before.MatchDate)
	}

	harness.now = testNow.Add(7 * time.Hour)
	harness.source.transactions["uid-1"] = []eb.Transaction{
		withTransactionDate(bookedTransaction("REF-1", "12.34"), "2026-08-05"),
	}
	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil || result.Unchanged != 1 || result.Changed != 0 || result.Inserted != 0 {
		t.Fatalf("result = %+v, %v", result, err)
	}

	after := readMatchRow(t, harness, key)
	if after.MatchDate != (sql.NullString{String: "2026-08-05", Valid: true}) {
		t.Fatalf("the match date was not backfilled: %+v", after.MatchDate)
	}
	if after.Revision != before.Revision || after.LastChangedAt != before.LastChangedAt ||
		after.Digest != before.Digest {
		t.Fatalf("backfill changed the row: before %+v after %+v", before, after)
	}

	// A stored match date is not overwritten by an unchanged row.
	harness.now = testNow.Add(14 * time.Hour)
	harness.source.transactions["uid-1"] = []eb.Transaction{
		withTransactionDate(bookedTransaction("REF-1", "12.34"), "2026-08-04"),
	}
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	if again := readMatchRow(t, harness, key); again.MatchDate != after.MatchDate {
		t.Fatalf("an unchanged row rewrote its match date: %+v", again.MatchDate)
	}
}

func TestChangedRowTakesTheNewMatchDate(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	harness.source.transactions["uid-1"] = []eb.Transaction{
		withTransactionDate(bookedTransaction("REF-1", "12.34"), "2026-08-05"),
	}
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	before := readMatchRow(t, harness, key)

	harness.now = testNow.Add(7 * time.Hour)
	harness.source.transactions["uid-1"] = []eb.Transaction{
		withTransactionDate(bookedTransaction("REF-1", "99.99"), "2026-08-04"),
	}
	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil || result.Changed != 1 {
		t.Fatalf("result = %+v, %v", result, err)
	}
	after := readMatchRow(t, harness, key)
	if after.MatchDate != (sql.NullString{String: "2026-08-04", Valid: true}) || after.Revision <= before.Revision {
		t.Fatalf("changed row = %+v (before %+v)", after, before)
	}
}

func TestGoCardlessRowsStoreNoMatchDate(t *testing.T) {
	t.Parallel()
	harness, stub := newGoCardlessFetchTest(t, nil)
	key := harness.addAccount(t, "gc-1", false)
	stub.response["gc-1"] = gcBody([]string{gcBooked("REF-1", "2026-08-06", "-12.34")}, 0)
	if result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil || result.Inserted != 1 {
		t.Fatalf("result = %+v, %v", result, err)
	}
	if row := readMatchRow(t, harness, key); row.MatchDate.Valid {
		t.Fatalf("GoCardless stored a match date: %+v", row.MatchDate)
	}
}
