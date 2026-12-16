package fetch

import (
	"context"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
)

// gcVersion is one bank version of a card payment: provisional rows carry no merchant name.
func gcVersion(reference, bookingDate, merchant, amount string) string {
	return gcVersionWithID(reference, bookingDate, merchant, amount, "T-1")
}

// gcVersionWithID is gcVersion with an explicit transaction ID; an empty one is omitted.
func gcVersionWithID(reference, bookingDate, merchant, amount, transactionID string) string {
	row := `{"entryReference":"` + reference + `","bookingDate":"` + bookingDate +
		`","valueDate":"2026-08-02",`
	if transactionID != "" {
		row += `"transactionId":"` + transactionID + `",`
	}
	row += `"transactionAmount":{"amount":"` + amount +
		`","currency":"EUR"},"debtorName":"Owner","creditorAccount":{"iban":"LU000000000000000001"},` +
		`"remittanceInformationUnstructuredArray":["CARD ` + bookingDate + `"]`
	if merchant != "" {
		row += `,"creditorName":"` + merchant + `"`
	}

	return row + `}`
}

func TestGoCardlessVersionsNeedAMatchingTransactionIDOnBothRows(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		first, sec string
		superseded int
	}{
		{"same ID collapses", "T-1", "T-1", 1},
		{"no IDs are kept", "", "", 0},
		{"one ID is kept", "T-1", "", 0},
		{"different IDs are kept", "T-1", "T-2", 0},
	}
	for _, tc := range cases {
		harness, stub := newGoCardlessFetchTest(t, nil)
		key := harness.addAccount(t, "gc-1", false)
		stub.response["gc-1"] = gcBody([]string{
			gcVersionWithID("REF-1", "2026-08-03", "", "-12.34", tc.first),
			gcVersionWithID("REF-1", "2026-08-05", "Cafe", "-12.34", tc.sec),
		}, 0)

		result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if result.SupersededVersions != tc.superseded {
			t.Fatalf("%s: result = %+v", tc.name, result)
		}
		// Rows that are not one event both survive; the reused reference is then the collision
		// rule's business, which keeps both under content identity.
		wantRows := 2 - tc.superseded
		if got := harness.storedRows(t, key); len(got) != wantRows {
			t.Fatalf("%s: stored %d rows, want %d", tc.name, len(got), wantRows)
		}
		if tc.superseded == 0 && (result.Inserted != 2 || result.AmbiguousReferences != 2) {
			t.Fatalf("%s: result = %+v", tc.name, result)
		}
	}
}

func TestEnableBankingVersionsKeepTheOptionalTransactionIDRule(t *testing.T) {
	t.Parallel()
	row := func(transactionID string) bankVersion {
		return bankVersion{
			reference: "REF-1", transactionID: transactionID, amount: "1.00", creditDebit: "debit",
			currency: "EUR", valueDate: "2026-08-02",
		}
	}
	identity := func(version bankVersion) bankVersion { return version }
	for _, tc := range []struct {
		name    string
		rows    []bankVersion
		dropped int
	}{
		{"no IDs", []bankVersion{row(""), row("")}, 1},
		{"one ID", []bankVersion{row("T-1"), row("")}, 1},
		{"same ID", []bankVersion{row("T-1"), row("T-1")}, 1},
		{"different IDs", []bankVersion{row("T-1"), row("T-2")}, 0},
	} {
		_, dropped := collapseSupersededVersions(tc.rows, identity)
		want := tc.dropped
		name := tc.name
		if dropped != want {
			t.Fatalf("%s: dropped %d, want %d", name, dropped, want)
		}
	}
}

func TestGoCardlessResponseWithBothVersionsKeepsTheLaterOne(t *testing.T) {
	t.Parallel()
	for _, order := range []bool{false, true} {
		harness, stub := newGoCardlessFetchTest(t, nil)
		key := harness.addAccount(t, "gc-1", false)
		provisional := gcVersion("REF-1", "2026-08-03", "", "-12.34")
		final := gcVersion("REF-1", "2026-08-05", "Cafe", "-12.34")
		rows := []string{provisional, final}
		if order {
			rows = []string{final, provisional}
		}
		stub.response["gc-1"] = gcBody(rows, 0)

		result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
		if err != nil {
			t.Fatal(err)
		}
		if result.Inserted != 1 || result.SupersededVersions != 1 || result.AmbiguousReferences != 0 {
			t.Fatalf("result = %+v", result)
		}
		stored := harness.storedRows(t, key)
		if len(stored) != 1 || stored[0].Kind != "reference" || stored[0].Identity != "REF-1" {
			t.Fatalf("rows = %+v", stored)
		}
		var booking, name string
		if err := harness.database.QueryRowContext(
			context.Background(), "SELECT booking_date, counterparty_name FROM transactions WHERE source_account_key = ?", key[:],
		).Scan(&booking, &name); err != nil {
			t.Fatal(err)
		}
		if booking != "2026-08-05" || name != "Cafe" {
			t.Fatalf("kept %s %q", booking, name)
		}
	}
}

func TestGoCardlessSupersededVersionTiePrefersTheNamedRow(t *testing.T) {
	t.Parallel()
	harness, stub := newGoCardlessFetchTest(t, nil)
	key := harness.addAccount(t, "gc-1", false)
	stub.response["gc-1"] = gcBody([]string{
		gcVersion("REF-1", "2026-08-05", "Cafe", "-12.34"),
		gcVersion("REF-1", "2026-08-05", "", "-12.34"),
	}, 0)

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 1 || result.SupersededVersions != 1 {
		t.Fatalf("result = %+v", result)
	}
	var name string
	if err := harness.database.QueryRowContext(
		context.Background(), "SELECT counterparty_name FROM transactions WHERE source_account_key = ?", key[:],
	).Scan(&name); err != nil || name != "Cafe" {
		t.Fatalf("name = %q, %v", name, err)
	}
}

func TestGoCardlessProvisionalThenBothVersionsIsOneChangeAtSource(t *testing.T) {
	t.Parallel()
	harness, stub := newGoCardlessFetchTest(t, nil)
	key := harness.addAccount(t, "gc-1", false)
	provisional := gcVersion("REF-1", "2026-08-03", "", "-12.34")
	final := gcVersion("REF-1", "2026-08-05", "Cafe", "-12.34")
	stub.response["gc-1"] = gcBody([]string{provisional}, 0)
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	first := harness.storedRows(t, key)

	stub.response["gc-1"] = gcBody([]string{provisional, final}, 0)
	harness.now = testNow.Add(7 * time.Hour)
	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 0 || result.Changed != 1 || result.SupersededVersions != 1 || result.AmbiguousReferences != 0 {
		t.Fatalf("second fetch = %+v", result)
	}
	second := harness.storedRows(t, key)
	if len(second) != 1 || second[0].Kind != "reference" || second[0].Identity != "REF-1" ||
		second[0].Digest == first[0].Digest {
		t.Fatalf("rows = %+v", second)
	}

	harness.now = testNow.Add(14 * time.Hour)
	result, err = harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 0 || result.Changed != 0 || result.Unchanged != 1 || result.SupersededVersions != 1 {
		t.Fatalf("third fetch = %+v", result)
	}
	third := harness.storedRows(t, key)
	if len(third) != 1 || third[0].Digest != second[0].Digest || third[0].LastChangedAt != second[0].LastChangedAt {
		t.Fatalf("rows = %+v", third)
	}
}

func TestGoCardlessSameReferenceWithDifferentAmountStaysACollision(t *testing.T) {
	t.Parallel()
	harness, stub := newGoCardlessFetchTest(t, nil)
	key := harness.addAccount(t, "gc-1", false)
	stub.response["gc-1"] = gcBody([]string{
		gcVersion("REF-1", "2026-08-03", "", "-12.34"),
		gcVersion("REF-1", "2026-08-05", "Cafe", "-15.00"),
	}, 0)

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 2 || result.SupersededVersions != 0 || result.AmbiguousReferences != 2 {
		t.Fatalf("result = %+v", result)
	}
	for _, row := range harness.storedRows(t, key) {
		if row.Kind != "content" {
			t.Fatalf("row = %+v", row)
		}
	}
}

func TestGoCardlessDifferentCounterpartyAccountOrTransactionIDStaysACollision(t *testing.T) {
	t.Parallel()
	base := gcVersion("REF-1", "2026-08-03", "", "-12.34")
	otherAccount := `{"entryReference":"REF-1","bookingDate":"2026-08-05","valueDate":"2026-08-02",` +
		`"transactionId":"T-1","transactionAmount":{"amount":"-12.34","currency":"EUR"},` +
		`"creditorAccount":{"iban":"LU000000000000000002"}}`
	otherID := `{"entryReference":"REF-1","bookingDate":"2026-08-05","valueDate":"2026-08-02",` +
		`"transactionId":"T-2","transactionAmount":{"amount":"-12.34","currency":"EUR"},` +
		`"creditorAccount":{"iban":"LU000000000000000001"}}`
	for _, other := range []string{otherAccount, otherID} {
		harness, stub := newGoCardlessFetchTest(t, nil)
		harness.addAccount(t, "gc-1", false)
		stub.response["gc-1"] = gcBody([]string{base, other}, 0)
		result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
		if err != nil {
			t.Fatal(err)
		}
		if result.Inserted != 2 || result.SupersededVersions != 0 || result.AmbiguousReferences != 2 {
			t.Fatalf("result = %+v", result)
		}
	}
}

// ebVersion is one bank version of a card payment: provisional rows carry no merchant name.
func ebVersion(reference, bookingDate, merchant, amount string) eb.Transaction {
	row := bookedTransaction(reference, amount)
	row.BookingDate = bookingDate
	row.ValueDate = "2026-08-02"
	row.TransactionID = "T-1"
	row.CreditorAccount.IBAN = "LU000000000000000001"
	row.Creditor.Name = merchant

	return row
}

func TestEnableBankingResponseWithBothVersionsKeepsTheLaterOne(t *testing.T) {
	t.Parallel()
	for _, order := range []bool{false, true} {
		harness := newFetchTest(t)
		key := harness.addAccount(t, "uid-1", false)
		provisional := ebVersion("REF-1", "2026-08-03", "", "12.34")
		final := ebVersion("REF-1", "2026-08-05", "Cafe", "12.34")
		rows := []eb.Transaction{provisional, final}
		if order {
			rows = []eb.Transaction{final, provisional}
		}
		harness.source.transactions["uid-1"] = rows

		result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
		if err != nil {
			t.Fatal(err)
		}
		if result.Inserted != 1 || result.SupersededVersions != 1 || result.AmbiguousReferences != 0 {
			t.Fatalf("result = %+v", result)
		}
		stored := harness.storedRows(t, key)
		if len(stored) != 1 || stored[0].Kind != "reference" || stored[0].Identity != "REF-1" {
			t.Fatalf("rows = %+v", stored)
		}
		var booking, name string
		if err := harness.database.QueryRowContext(
			context.Background(), "SELECT booking_date, counterparty_name FROM transactions WHERE source_account_key = ?", key[:],
		).Scan(&booking, &name); err != nil {
			t.Fatal(err)
		}
		if booking != "2026-08-05" || name != "Cafe" {
			t.Fatalf("kept %s %q", booking, name)
		}
	}
}

func TestEnableBankingProvisionalThenBothVersionsIsOneChangeAtSource(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	provisional := ebVersion("REF-1", "2026-08-03", "", "12.34")
	final := ebVersion("REF-1", "2026-08-05", "Cafe", "12.34")
	harness.source.transactions["uid-1"] = []eb.Transaction{provisional}
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	first := harness.storedRows(t, key)

	harness.source.transactions["uid-1"] = []eb.Transaction{provisional, final}
	harness.now = testNow.Add(7 * time.Hour)
	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 0 || result.Changed != 1 || result.SupersededVersions != 1 || result.AmbiguousReferences != 0 {
		t.Fatalf("second fetch = %+v", result)
	}
	second := harness.storedRows(t, key)
	if len(second) != 1 || second[0].Kind != "reference" || second[0].Identity != "REF-1" ||
		second[0].Digest == first[0].Digest {
		t.Fatalf("rows = %+v", second)
	}

	harness.now = testNow.Add(14 * time.Hour)
	result, err = harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 0 || result.Changed != 0 || result.Unchanged != 1 || result.SupersededVersions != 1 {
		t.Fatalf("third fetch = %+v", result)
	}
	third := harness.storedRows(t, key)
	if len(third) != 1 || third[0].Digest != second[0].Digest || third[0].LastChangedAt != second[0].LastChangedAt {
		t.Fatalf("rows = %+v", third)
	}
}

func TestEnableBankingSameReferenceWithDifferentEventStaysACollision(t *testing.T) {
	t.Parallel()
	base := ebVersion("REF-1", "2026-08-03", "", "12.34")
	differentAmount := ebVersion("REF-1", "2026-08-05", "Cafe", "15.00")
	differentSign := ebVersion("REF-1", "2026-08-05", "Cafe", "12.34")
	differentSign.CreditDebitIndicator = "CRDT"
	differentValueDate := ebVersion("REF-1", "2026-08-05", "Cafe", "12.34")
	differentValueDate.ValueDate = "2026-08-03"
	differentAccount := ebVersion("REF-1", "2026-08-05", "Cafe", "12.34")
	differentAccount.CreditorAccount.IBAN = "LU000000000000000002"
	differentID := ebVersion("REF-1", "2026-08-05", "Cafe", "12.34")
	differentID.TransactionID = "T-2"
	for _, other := range []eb.Transaction{
		differentAmount, differentSign, differentValueDate, differentAccount, differentID,
	} {
		harness := newFetchTest(t)
		key := harness.addAccount(t, "uid-1", false)
		harness.source.transactions["uid-1"] = []eb.Transaction{base, other}
		result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
		if err != nil {
			t.Fatal(err)
		}
		if result.Inserted != 2 || result.SupersededVersions != 0 || result.AmbiguousReferences != 2 {
			t.Fatalf("result = %+v", result)
		}
		for _, row := range harness.storedRows(t, key) {
			if row.Kind != "content" {
				t.Fatalf("row = %+v", row)
			}
		}
	}
}

func TestEnableBankingStoredReferenceWithDifferentAmountStaysACollision(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	harness.source.transactions["uid-1"] = []eb.Transaction{ebVersion("REF-1", "2026-08-03", "", "12.34")}
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	harness.source.transactions["uid-1"] = []eb.Transaction{ebVersion("REF-1", "2026-08-05", "Cafe", "15.00")}
	harness.now = testNow.Add(7 * time.Hour)
	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.AmbiguousReferences != 1 || result.Inserted != 1 || result.SupersededVersions != 0 {
		t.Fatalf("result = %+v", result)
	}
	if rows := harness.storedRows(t, key); len(rows) != 2 {
		t.Fatalf("rows = %+v", rows)
	}
}

// A lone later row under a stored reference rewrites the stored row only when it is provably the
// same event: both rows carry the same value date, the later booking is within linkWindowDays, and
// the provider is not GoCardless. Anything else keeps both rows (review F-20).
func TestALaterRowUnderAStoredReferenceIsACorrectionOnlyWhenProvable(t *testing.T) {
	t.Parallel()
	for _, check := range []struct {
		name                     string
		firstBooking, firstValue string
		secondBooking, secondVal string
		wantRows, wantAmbiguous  int
	}{
		{"monthly mandate without value dates", "2026-07-05", "", "2026-08-05", "", 2, 1},
		{"rebooked card payment", "2026-08-03", "2026-08-03", "2026-08-06", "2026-08-03", 1, 0},
		{"same value date beyond the window", "2026-07-20", "2026-07-20", "2026-08-06", "2026-07-20", 2, 1},
		{"no value dates three days apart", "2026-08-03", "", "2026-08-06", "", 2, 1},
		{"one side without a value date", "2026-08-03", "2026-08-03", "2026-08-06", "", 2, 1},
	} {
		t.Run(check.name, func(t *testing.T) {
			t.Parallel()
			harness := newFetchTest(t)
			key := harness.addAccount(t, "uid-1", false)
			first := bookedTransaction("RENT-MANDATE", "1200.00")
			first.BookingDate, first.ValueDate = check.firstBooking, check.firstValue
			harness.source.transactions["uid-1"] = []eb.Transaction{first}
			if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
				t.Fatal(err)
			}
			harness.now = testNow.Add(24 * time.Hour)
			second := bookedTransaction("RENT-MANDATE", "1200.00")
			second.BookingDate, second.ValueDate = check.secondBooking, check.secondVal
			harness.source.transactions["uid-1"] = []eb.Transaction{second}
			result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
			if err != nil {
				t.Fatal(err)
			}
			if rows := harness.storedRows(t, key); len(rows) != check.wantRows ||
				result.AmbiguousReferences != check.wantAmbiguous {
				t.Fatalf("result = %+v, rows = %+v", result, rows)
			}
		})
	}
}

// Without the transaction ID, which is not stored, a GoCardless row is never taken as a later
// version of a stored one unless the same response carries both versions under one ID.
func TestGoCardlessLoneLaterRowKeepsTheStoredRow(t *testing.T) {
	t.Parallel()
	harness, stub := newGoCardlessFetchTest(t, nil)
	key := harness.addAccount(t, "gc-1", false)
	stub.response["gc-1"] = gcBody([]string{gcVersion("REF-1", "2026-08-03", "", "-12.34")}, 0)
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	stub.response["gc-1"] = gcBody([]string{gcVersion("REF-1", "2026-08-05", "Cafe", "-12.34")}, 0)
	harness.now = testNow.Add(7 * time.Hour)
	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if rows := harness.storedRows(t, key); len(rows) != 2 || result.AmbiguousReferences != 1 {
		t.Fatalf("result = %+v, rows = %+v", result, rows)
	}
}
