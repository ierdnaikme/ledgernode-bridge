package fetch

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
)

// Made-up values shaped like a bank that books a card payment provisionally and replaces it.
func provisionalTransaction(amount, booking, purchase string) eb.Transaction {
	transaction := bookedTransaction("", amount)
	transaction.BookingDate = booking
	transaction.TransactionDate = purchase
	transaction.RemittanceInformation = []string{"CARD OPERATION"}
	transaction.Creditor = eb.TransactionParty{}

	return transaction
}

func finalTransaction(reference, amount, booking, purchase string) eb.Transaction {
	transaction := bookedTransaction(reference, amount)
	transaction.BookingDate = booking
	transaction.ValueDate = booking
	transaction.TransactionDate = purchase
	transaction.RemittanceInformation = []string{"PURCHASE 03/08/26 EXAMPLE SHOP"}
	transaction.Creditor = eb.TransactionParty{Name: "Example Shop"}

	return transaction
}

type supersedeRow struct {
	Kind        string
	Identity    string
	Digest      string
	Supersedes  sql.NullString
	Vanished    sql.NullInt64
	FirstSeenAt int64
	Revision    int64
	Booking     string
	Amount      string
}

func supersedeRows(t testing.TB, harness *fetchTest, key [16]byte) []supersedeRow {
	t.Helper()
	rows, err := harness.database.QueryContext(context.Background(), `
		SELECT identity_kind, identity, source_content_digest, supersedes_digest, vanished_at,
		       first_seen_at, change_revision, booking_date, amount_text
		FROM transactions WHERE source_account_key = ?`, key[:])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var all []supersedeRow
	for rows.Next() {
		var row supersedeRow
		if err := rows.Scan(&row.Kind, &row.Identity, &row.Digest, &row.Supersedes, &row.Vanished,
			&row.FirstSeenAt, &row.Revision, &row.Booking, &row.Amount); err != nil {
			t.Fatal(err)
		}
		all = append(all, row)
	}

	return all
}

// rowWithAmount returns the one stored row with that amount.
func rowWithAmount(t testing.TB, harness *fetchTest, key [16]byte, amount string) supersedeRow {
	t.Helper()
	var found []supersedeRow
	for _, row := range supersedeRows(t, harness, key) {
		if row.Amount == amount {
			found = append(found, row)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d rows carry amount %s: %+v", len(found), amount, found)
	}

	return found[0]
}

func TestFinalRowReplacesTheProvisionalRowInPlace(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	harness.source.transactions["uid-1"] = []eb.Transaction{
		provisionalTransaction("23.50", "2026-08-03", "2026-08-01"),
		bookedTransaction("REF-OTHER", "5.00"),
	}
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	before := rowWithAmount(t, harness, key, "23.50")
	if before.Kind != "content" {
		t.Fatalf("the provisional row is stored as %q", before.Kind)
	}

	harness.source.transactions["uid-1"] = []eb.Transaction{
		finalTransaction("REF-FINAL-1", "23.50", "2026-08-06", "2026-08-01"),
		bookedTransaction("REF-OTHER", "5.00"),
	}
	second := fetchAgain(t, harness, 7)
	if second.ReplacedVersions != 1 || second.Inserted != 0 || second.Changed != 0 ||
		second.VanishedRows != 0 || second.VanishGuardTrips != 0 || second.Unchanged != 1 {
		t.Fatalf("second = %+v", second)
	}
	after := supersedeRows(t, harness, key)
	if len(after) != 2 {
		t.Fatalf("the replacement created a second row: %+v", after)
	}
	row := rowWithAmount(t, harness, key, "23.50")
	if row.Kind != "reference" || row.Identity != "REF-FINAL-1" || row.Digest == before.Digest ||
		row.Supersedes != (sql.NullString{String: before.Digest, Valid: true}) || row.Vanished.Valid ||
		row.FirstSeenAt != before.FirstSeenAt || row.Revision <= before.Revision || row.Booking != "2026-08-06" {
		t.Fatalf("converted row = %+v (before %+v)", row, before)
	}
	var recorded, lastFetch int
	if err := harness.database.QueryRowContext(context.Background(), `
		SELECT a.replaced_versions, c.last_fetch_replaced
		FROM fetch_attempts a JOIN bank_connections c ON c.id = a.connection_id
		ORDER BY a.id DESC LIMIT 1`).Scan(&recorded, &lastFetch); err != nil || recorded != 1 || lastFetch != 1 {
		t.Fatalf("recorded replacements = %d, %d, %v", recorded, lastFetch, err)
	}

	// The overlap window sends the final row again: unchanged, and the link is kept.
	third := fetchAgain(t, harness, 1)
	if third.ReplacedVersions != 0 || third.Unchanged != 2 || third.Changed != 0 {
		t.Fatalf("third = %+v", third)
	}
	again := rowWithAmount(t, harness, key, "23.50")
	if again.Revision != row.Revision || again.Supersedes != row.Supersedes {
		t.Fatalf("a replay changed the row: %+v -> %+v", row, again)
	}

	// A later correction of the final row clears the link: the phone knows it under its own identity.
	corrected := finalTransaction("REF-FINAL-1", "23.50", "2026-08-06", "2026-08-01")
	corrected.RemittanceInformation = []string{"PURCHASE 03/08/26 EXAMPLE SHOP 0042"}
	harness.source.transactions["uid-1"] = []eb.Transaction{corrected, bookedTransaction("REF-OTHER", "5.00")}
	fourth := fetchAgain(t, harness, 1)
	if fourth.Changed != 1 {
		t.Fatalf("fourth = %+v", fourth)
	}
	if final := rowWithAmount(t, harness, key, "23.50"); final.Supersedes.Valid || final.Revision <= again.Revision {
		t.Fatalf("a corrected row kept its link: %+v", final)
	}
}

func TestReplacementAfterAnEarlierDisappearanceStillLinks(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	harness.source.transactions["uid-1"] = []eb.Transaction{provisionalTransaction("23.50", "2026-08-03", "2026-08-01")}
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	before := rowWithAmount(t, harness, key, "23.50")

	// A bank that removes the row one fetch before it adds the replacement.
	harness.source.transactions["uid-1"] = nil
	gone := fetchAgain(t, harness, 7)
	if gone.VanishedRows != 1 || gone.ReplacedVersions != 0 {
		t.Fatalf("gone = %+v", gone)
	}

	harness.source.transactions["uid-1"] = []eb.Transaction{finalTransaction("REF-FINAL-1", "23.50", "2026-08-07", "2026-08-01")}
	linked := fetchAgain(t, harness, 7)
	if linked.ReplacedVersions != 1 || linked.Inserted != 0 || linked.VanishedRows != 0 {
		t.Fatalf("linked = %+v", linked)
	}
	row := rowWithAmount(t, harness, key, "23.50")
	if row.Kind != "reference" || row.Supersedes != (sql.NullString{String: before.Digest, Valid: true}) || row.Vanished.Valid {
		t.Fatalf("row = %+v", row)
	}
}

func TestNothingIsLinkedWhenTheGuardTrips(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	var first []eb.Transaction
	for index := 1; index <= 6; index++ {
		first = append(first, provisionalTransaction(fmt.Sprintf("%d.50", index), "2026-08-03", "2026-08-01"))
	}
	harness.source.transactions["uid-1"] = first
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}

	// Only one final row comes back and six provisional rows are missing: an incomplete response.
	harness.source.transactions["uid-1"] = []eb.Transaction{finalTransaction("REF-FINAL-1", "1.50", "2026-08-06", "2026-08-01")}
	result := fetchAgain(t, harness, 7)
	if result.VanishGuardTrips != 1 || result.ReplacedVersions != 0 || result.Inserted != 1 || result.VanishedRows != 0 {
		t.Fatalf("result = %+v", result)
	}
	for _, row := range supersedeRows(t, harness, key) {
		if row.Supersedes.Valid || row.Vanished.Valid {
			t.Fatalf("the guard did not hold: %+v", row)
		}
	}
	if rows := supersedeRows(t, harness, key); len(rows) != 7 {
		t.Fatalf("stored rows = %d, want the six provisional rows and the new final row", len(rows))
	}
}

func TestUnequalGroupsLinkNothingAndCountTheDisappearances(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	harness.source.transactions["uid-1"] = []eb.Transaction{
		provisionalTransaction("23.50", "2026-08-03", "2026-08-01"),
		provisionalTransaction("23.50", "2026-08-04", "2026-08-01"),
	}
	if first, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil || first.Inserted != 2 {
		t.Fatalf("first = %+v, %v", first, err)
	}

	harness.source.transactions["uid-1"] = []eb.Transaction{finalTransaction("REF-FINAL-1", "23.50", "2026-08-06", "2026-08-01")}
	result := fetchAgain(t, harness, 7)
	if result.ReplacedVersions != 0 || result.Inserted != 1 || result.VanishedRows != 2 {
		t.Fatalf("result = %+v", result)
	}
	var linked int
	if err := harness.database.QueryRowContext(context.Background(),
		"SELECT COUNT(*) FROM transactions WHERE source_account_key = ? AND supersedes_digest IS NOT NULL", key[:],
	).Scan(&linked); err != nil || linked != 0 {
		t.Fatalf("linked rows = %d, %v", linked, err)
	}
}

func TestTwoAndTwoReplacementsPairInOrder(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	first := provisionalTransaction("23.50", "2026-08-03", "2026-08-01")
	second := provisionalTransaction("23.50", "2026-08-04", "2026-08-01")
	harness.source.transactions["uid-1"] = []eb.Transaction{first, second}
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	originals := map[string]string{}
	rows, err := harness.database.QueryContext(context.Background(),
		"SELECT booking_date, source_content_digest FROM transactions WHERE source_account_key = ?", key[:])
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var booking, digest string
		if err := rows.Scan(&booking, &digest); err != nil {
			t.Fatal(err)
		}
		originals[booking] = digest
	}
	_ = rows.Close()

	harness.source.transactions["uid-1"] = []eb.Transaction{
		finalTransaction("BGL-2", "23.50", "2026-08-07", "2026-08-01"),
		finalTransaction("REF-FINAL-1", "23.50", "2026-08-06", "2026-08-01"),
	}
	result := fetchAgain(t, harness, 7)
	if result.ReplacedVersions != 2 || result.Inserted != 0 || result.VanishedRows != 0 {
		t.Fatalf("result = %+v", result)
	}
	want := map[string]string{"REF-FINAL-1": originals["2026-08-03"], "BGL-2": originals["2026-08-04"]}
	got := map[string]string{}
	finals, err := harness.database.QueryContext(context.Background(),
		"SELECT identity, supersedes_digest FROM transactions WHERE source_account_key = ?", key[:])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = finals.Close() }()
	for finals.Next() {
		var identity string
		var supersedes sql.NullString
		if err := finals.Scan(&identity, &supersedes); err != nil {
			t.Fatal(err)
		}
		got[identity] = supersedes.String
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("pairs = %v, want %v", got, want)
	}
}

func TestGoCardlessRowsAreNeverLinked(t *testing.T) {
	t.Parallel()
	harness, stub := newGoCardlessFetchTest(t, nil)
	key := harness.addAccount(t, "gc-1", false)
	stub.response["gc-1"] = gcBody([]string{
		`{"bookingDate":"2026-08-03","transactionAmount":{"amount":"-23.50","currency":"EUR"},"remittanceInformationUnstructured":"CARD"}`,
	}, 0)
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	stub.response["gc-1"] = gcBody([]string{gcBooked("REF-FINAL-1", "2026-08-07", "-23.50")}, 0)
	result := fetchAgain(t, harness, 7)
	if result.ReplacedVersions != 0 || result.Inserted != 1 || result.VanishedRows != 1 {
		t.Fatalf("result = %+v", result)
	}
	for _, row := range supersedeRows(t, harness, key) {
		if row.Supersedes.Valid {
			t.Fatalf("GoCardless row linked: %+v", row)
		}
	}
}
