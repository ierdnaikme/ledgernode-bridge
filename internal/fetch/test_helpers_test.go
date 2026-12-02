package fetch

import (
	"context"
	"crypto/rand"
	"database/sql"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state/statetest"
)

var testNow = time.Date(2026, time.August, 7, 9, 0, 0, 0, time.UTC)

type sourceCall struct {
	AccountUID string
	From       string
	To         string
}

// stubSource stands in for the Enable Banking client and records exactly what the fetch asked for.
type stubSource struct {
	mutex        sync.Mutex
	calls        []sourceCall
	transactions map[string][]eb.Transaction
	failures     map[string]error
}

func newStubSource() *stubSource {
	return &stubSource{
		transactions: make(map[string][]eb.Transaction),
		failures:     make(map[string]error),
	}
}

func (s *stubSource) Transactions(_ context.Context, accountUID, dateFrom, dateTo string) ([]eb.Transaction, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.calls = append(s.calls, sourceCall{AccountUID: accountUID, From: dateFrom, To: dateTo})
	if err, failing := s.failures[accountUID]; failing {
		return nil, err
	}

	return s.transactions[accountUID], nil
}

func (s *stubSource) callsFor(accountUID string) []sourceCall {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	matching := make([]sourceCall, 0, len(s.calls))
	for _, call := range s.calls {
		if call.AccountUID == accountUID {
			matching = append(matching, call)
		}
	}

	return matching
}

type fetchTest struct {
	service    *Service
	database   *sql.DB
	source     *stubSource
	connection [16]byte
	now        time.Time
}

func newFetchTest(t testing.TB) *fetchTest {
	t.Helper()
	dataDirectory := filepath.Join(t.TempDir(), "data")
	database, err := statetest.Open(dataDirectory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	source := newStubSource()
	harness := &fetchTest{database: database, source: source, now: testNow}
	harness.service = NewService(database, source, Config{
		Now:    func() time.Time { return harness.now },
		Random: rand.Reader,
	})
	harness.connection = harness.addConnection(t, "Test Bank", "FI")

	return harness
}

func (h *fetchTest) addConnection(t testing.TB, name, country string) [16]byte {
	t.Helper()
	var identifier [16]byte
	if _, err := rand.Read(identifier[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := h.database.ExecContext(context.Background(), `
		INSERT INTO bank_connections(
			id, eb_session_id, aspsp_name, aspsp_country, valid_until, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?)
	`, identifier[:], "session-"+name, name, country, testNow.AddDate(0, 3, 0).Unix(),
		testNow.Unix(), testNow.Unix()); err != nil {
		t.Fatal(err)
	}

	return identifier
}

func (h *fetchTest) addAccount(t testing.TB, uid string, needsReview bool) [16]byte {
	t.Helper()
	return h.addAccountTo(t, h.connection, uid, needsReview)
}

func (h *fetchTest) addAccountTo(t testing.TB, connection [16]byte, uid string, needsReview bool) [16]byte {
	t.Helper()
	var key [16]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	review := 0
	if needsReview {
		review = 1
	}
	if _, err := h.database.ExecContext(context.Background(), `
		INSERT INTO bank_accounts(
			source_account_key, connection_id, eb_account_uid, identification_hash, name,
			currency, iban_masked, needs_review, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, key[:], connection[:], uid, "hash-"+uid, "Everyday", "EUR", "FI •••• 0785",
		review, testNow.Unix(), testNow.Unix()); err != nil {
		t.Fatal(err)
	}

	return key
}

func (h *fetchTest) connectionID() string {
	return envelope.FormatUUID(h.connection)
}

func (h *fetchTest) watermark(t testing.TB, key [16]byte) string {
	t.Helper()
	var watermark sql.NullString
	if err := h.database.QueryRowContext(context.Background(),
		"SELECT fetch_watermark FROM bank_accounts WHERE source_account_key = ?", key[:],
	).Scan(&watermark); err != nil {
		t.Fatal(err)
	}

	return watermark.String
}

func (h *fetchTest) storedRows(t testing.TB, key [16]byte) []storedRow {
	t.Helper()
	rows, err := h.database.QueryContext(context.Background(), `
		SELECT identity_kind, identity, entry_reference, amount_text, source_content_digest,
		       first_seen_at, last_changed_at, fetched_at
		FROM transactions WHERE source_account_key = ?
		ORDER BY identity_kind, identity
	`, key[:])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	stored := make([]storedRow, 0, 4)
	for rows.Next() {
		var row storedRow
		var reference sql.NullString
		if err := rows.Scan(
			&row.Kind, &row.Identity, &reference, &row.Amount, &row.Digest,
			&row.FirstSeenAt, &row.LastChangedAt, &row.FetchedAt,
		); err != nil {
			t.Fatal(err)
		}
		row.EntryReference = reference.String
		stored = append(stored, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	return stored
}

type storedRow struct {
	Kind           string
	Identity       string
	EntryReference string
	Amount         string
	Digest         string
	FirstSeenAt    int64
	LastChangedAt  int64
	FetchedAt      int64
}

func bookedTransaction(reference, amount string) eb.Transaction {
	return eb.Transaction{
		EntryReference:        reference,
		Amount:                eb.TransactionAmount{Amount: amount, Currency: "EUR"},
		CreditDebitIndicator:  "DBIT",
		Status:                "BOOK",
		BookingDate:           "2026-08-06",
		RemittanceInformation: []string{"CARD PURCHASE"},
		Creditor:              eb.TransactionParty{Name: "Grocery Store"},
	}
}
