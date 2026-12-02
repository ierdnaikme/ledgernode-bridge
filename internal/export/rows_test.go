package export

import (
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state/statetest"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

func exec(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func rowContent(account wire.UUID, reference string) envelope.TransactionContent {
	return envelope.TransactionContent{
		SourceAccountKey: envelope.FormatUUID(account), EntryReference: &reference, BookingDate: "2027-01-15",
		Amount: "4.20", Currency: "EUR", CreditDebit: "debit", Status: "booked", RemittanceInformation: []string{"coffee"},
	}
}

// insertRow stores a row with the bank reference given and returns its stored digest.
func insertRow(t *testing.T, db *sql.DB, account wire.UUID, revision int64, reference string) string {
	t.Helper()
	digest, err := rowContent(account, reference).Digest()
	if err != nil {
		t.Fatal(err)
	}
	exec(t, db, `INSERT INTO transactions(source_account_key, identity_kind, identity, entry_reference, booking_date,
        amount_text, currency, credit_debit, status, remittance_json, source_content_digest, first_seen_at,
        last_changed_at, fetched_at, change_revision)
        VALUES (?, 'reference', ?, ?, '2027-01-15', '4.20', 'EUR', 'debit', 'booked', '["coffee"]', ?, 0, 0, 0, ?)`,
		account.Bytes(), digest, reference, digest, revision)
	return digest
}

func TestStoredDigestsFindsTheRowThePhoneNamed(t *testing.T) {
	db, err := statetest.Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	connection, account := wire.NewUUID(), wire.NewUUID()
	exec(t, db, `INSERT INTO bank_connections(id, eb_session_id, aspsp_name, aspsp_country, valid_until, created_at,
        updated_at, provider, institution_id) VALUES (?, 'session', 'Example bank', 'DE', 0, 0, 0, 'enable_banking', NULL)`,
		connection.Bytes())
	exec(t, db, `INSERT INTO bank_accounts(source_account_key, connection_id, eb_account_uid, name, currency,
        iban_masked, needs_review, created_at, updated_at) VALUES (?, ?, 'uid', 'Example', 'EUR', '', 0, 0, 0)`,
		account.Bytes(), connection.Bytes())

	plain := insertRow(t, db, account, 1, "REF-1")
	// A reference with a zero-width space reaches the phone as none, under another digest.
	odd := "REF-" + string(rune(0x200b)) + "2"
	stored := insertRow(t, db, account, 2, odd)
	safe, changed := envelope.PhoneSafeContent(rowContent(account, odd))
	received, err := safe.Digest()
	if err != nil || !changed || received == stored {
		t.Fatalf("the phone-safe content did not change the digest: %v", err)
	}

	ctx := context.Background()
	for name, tc := range map[string]struct {
		named string
		want  []string
	}{
		"a row sent as stored":                  {plain, []string{plain}},
		"a row made phone-safe":                 {received, []string{stored}},
		"the stored digest the phone never saw": {stored, nil},
	} {
		got, err := StoredDigests(ctx, db, tc.named)
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
}
