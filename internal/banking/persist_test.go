package banking

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/state/statetest"
)

func openPersistDatabase(t *testing.T) *sql.DB {
	t.Helper()
	database, err := statetest.Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })

	return database
}

func counter() func() ([16]byte, error) {
	var next byte
	return func() ([16]byte, error) {
		next++

		return [16]byte{next}, nil
	}
}

func persistInTransaction(
	t *testing.T,
	database *sql.DB,
	write ConnectionWrite,
	accounts []Account,
	now time.Time,
	newID func() ([16]byte, error),
) ([16]byte, string, Outcome) {
	t.Helper()
	ctx := context.Background()
	transaction, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = transaction.Rollback() }()
	id, previous, err := UpsertConnection(ctx, transaction, write, now, newID)
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := PersistAccounts(ctx, transaction, id, accounts, now, newID)
	if err != nil {
		t.Fatal(err)
	}
	if err := transaction.Commit(); err != nil {
		t.Fatal(err)
	}

	return id, previous, outcome
}

func TestPersistStoresProviderAndRenewsInPlace(t *testing.T) {
	t.Parallel()
	database := openPersistDatabase(t)
	newID := counter()
	now := time.Unix(1000, 0)
	days := 90
	first := []Account{{
		UID: "acct-1", Name: "Main", Currency: "EUR", MaskedIdentifier: "LU •••• 1234",
		PrimaryAlias: "alias-a", Aliases: []string{"alias-a", "alias-b"},
	}}
	id, previous, outcome := persistInTransaction(t, database, ConnectionWrite{
		Provider: "gocardless", SessionID: "req-1", BankName: "Bank", Country: "LU",
		InstitutionID: "BANK_XX", MaxHistoricalDays: &days, ValidUntil: now.Add(time.Hour),
	}, first, now, newID)
	if previous != "" || outcome != (Outcome{Added: 1}) {
		t.Fatalf("previous = %q, outcome = %+v", previous, outcome)
	}
	var provider, institution string
	var window int
	if err := database.QueryRowContext(
		context.Background(), "SELECT provider, institution_id, max_historical_days FROM bank_connections WHERE id = ?", id[:],
	).Scan(&provider, &institution, &window); err != nil {
		t.Fatal(err)
	}
	if provider != "gocardless" || institution != "BANK_XX" || window != 90 {
		t.Fatalf("connection = %q %q %d", provider, institution, window)
	}

	renewed := []Account{{
		UID: "acct-2", Name: "Main", Currency: "EUR", PrimaryAlias: "alias-c",
		Aliases: []string{"alias-c", "alias-b"},
	}}
	again, previous, outcome := persistInTransaction(t, database, ConnectionWrite{
		Provider: "gocardless", Renewal: &id, SessionID: "req-2", BankName: "Bank", Country: "LU",
		InstitutionID: "BANK_XX", MaxHistoricalDays: &days,
	}, renewed, now.Add(time.Minute), newID)
	if again != id || previous != "req-1" || outcome != (Outcome{Matched: 1}) {
		t.Fatalf("id match %v, previous = %q, outcome = %+v", again == id, previous, outcome)
	}
	var uid string
	if err := database.QueryRowContext(
		context.Background(), "SELECT eb_account_uid FROM bank_accounts WHERE connection_id = ?", id[:],
	).Scan(&uid); err != nil || uid != "acct-2" {
		t.Fatalf("uid = %q, err = %v", uid, err)
	}
}

func TestUpsertConnectionRenewalIsProviderScoped(t *testing.T) {
	t.Parallel()
	database := openPersistDatabase(t)
	newID := counter()
	now := time.Unix(1000, 0)
	id, _, _ := persistInTransaction(t, database, ConnectionWrite{
		Provider: "enable_banking", SessionID: "session-1", BankName: "Bank", Country: "FI",
	}, nil, now, newID)

	transaction, err := database.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = UpsertConnection(context.Background(), transaction, ConnectionWrite{
		Provider: "gocardless", Renewal: &id, SessionID: "req-1", BankName: "Bank", Country: "FI",
	}, now, newID)
	if !errors.Is(err, ErrConnectionNotFound) {
		t.Fatalf("err = %v", err)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	var session string
	if err := database.QueryRowContext(
		context.Background(), "SELECT eb_session_id FROM bank_connections WHERE id = ?", id[:],
	).Scan(&session); err != nil || session != "session-1" {
		t.Fatalf("session = %q, err = %v", session, err)
	}
}

type storedAccount struct {
	uid     string
	key     [16]byte
	review  bool
	absent  bool
	retired bool
}

// storedAccounts returns the connection's accounts keyed by their primary alias.
func storedAccounts(t *testing.T, database *sql.DB, connection [16]byte) map[string]storedAccount {
	t.Helper()
	rows, err := database.QueryContext(context.Background(), `
		SELECT identification_hash, eb_account_uid, source_account_key, needs_review,
		       absent_since IS NOT NULL, retired_at IS NOT NULL
		FROM bank_accounts WHERE connection_id = ?
	`, connection[:])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	accounts := make(map[string]storedAccount)
	for rows.Next() {
		var alias, uid string
		var key []byte
		var review int
		var absent, retired bool
		if err := rows.Scan(&alias, &uid, &key, &review, &absent, &retired); err != nil {
			t.Fatal(err)
		}
		stored := storedAccount{uid: uid, review: review == 1, absent: absent, retired: retired}
		copy(stored.key[:], key)
		accounts[alias] = stored
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	return accounts
}

func twoAccounts(prefix string) []Account {
	return []Account{
		{UID: prefix + "-acct-a", Name: "A", Currency: "EUR", PrimaryAlias: "iban-a", Aliases: []string{"iban-a"}},
		{UID: prefix + "-acct-b", Name: "B", Currency: "EUR", PrimaryAlias: "iban-b", Aliases: []string{"iban-b"}},
	}
}

func TestRenewalMarksRetainedAccountsMissingFromItNoLongerShared(t *testing.T) {
	t.Parallel()
	database := openPersistDatabase(t)
	newID := counter()
	now := time.Unix(1000, 0)
	id, _, outcome := persistInTransaction(t, database, ConnectionWrite{
		Provider: "gocardless", SessionID: "req-1", BankName: "Bank", Country: "LU",
	}, twoAccounts("req1"), now, newID)
	if outcome != (Outcome{Added: 2}) {
		t.Fatalf("first connection outcome = %+v", outcome)
	}
	first := storedAccounts(t, database, id)
	for alias, stored := range first {
		if stored.review || stored.absent {
			t.Fatalf("a first connection flagged %s: %+v", alias, stored)
		}
	}

	// The operator deselected B, so the renewed authorization carries only A.
	_, _, outcome = persistInTransaction(t, database, ConnectionWrite{
		Provider: "gocardless", Renewal: &id, SessionID: "req-2", BankName: "Bank", Country: "LU",
	}, twoAccounts("req2")[:1], now.Add(time.Minute), newID)
	if outcome != (Outcome{Matched: 1, Absent: 1}) {
		t.Fatalf("renewal outcome = %+v", outcome)
	}
	renewed := storedAccounts(t, database, id)
	if renewed["iban-a"].uid != "req2-acct-a" || renewed["iban-a"].review || renewed["iban-a"].absent ||
		renewed["iban-a"].key != first["iban-a"].key {
		t.Fatalf("matched account = %+v", renewed["iban-a"])
	}
	// B keeps the UID of the superseded authorization, so it must not stay fetchable. It is no longer
	// shared, not ambiguous, so it is not flagged for review.
	if renewed["iban-b"].uid != "req1-acct-b" || !renewed["iban-b"].absent || renewed["iban-b"].review ||
		renewed["iban-b"].retired || renewed["iban-b"].key != first["iban-b"].key {
		t.Fatalf("absent account = %+v", renewed["iban-b"])
	}
	var absentSince int64
	if err := database.QueryRowContext(
		context.Background(), "SELECT absent_since FROM bank_accounts WHERE eb_account_uid = 'req1-acct-b'",
	).Scan(&absentSince); err != nil || absentSince != now.Add(time.Minute).Unix() {
		t.Fatalf("absent_since = %d, err = %v", absentSince, err)
	}

	// A further renewal that still leaves B out keeps the date it first went missing.
	persistInTransaction(t, database, ConnectionWrite{
		Provider: "gocardless", Renewal: &id, SessionID: "req-3", BankName: "Bank", Country: "LU",
	}, twoAccounts("req3")[:1], now.Add(2*time.Minute), newID)
	if err := database.QueryRowContext(
		context.Background(), "SELECT absent_since FROM bank_accounts WHERE eb_account_uid = 'req1-acct-b'",
	).Scan(&absentSince); err != nil || absentSince != now.Add(time.Minute).Unix() {
		t.Fatalf("absent_since after a second renewal = %d, err = %v", absentSince, err)
	}
}

func TestRenewalRestoresARetiredAccountItSharesAgain(t *testing.T) {
	t.Parallel()
	database := openPersistDatabase(t)
	newID := counter()
	now := time.Unix(1000, 0)
	id, _, _ := persistInTransaction(t, database, ConnectionWrite{
		Provider: "gocardless", SessionID: "req-1", BankName: "Bank", Country: "LU",
	}, twoAccounts("req1"), now, newID)
	first := storedAccounts(t, database, id)
	persistInTransaction(t, database, ConnectionWrite{
		Provider: "gocardless", Renewal: &id, SessionID: "req-2", BankName: "Bank", Country: "LU",
	}, twoAccounts("req2")[:1], now.Add(time.Minute), newID)
	if _, err := database.ExecContext(
		context.Background(), "UPDATE bank_accounts SET retired_at = ? WHERE absent_since IS NOT NULL", now.Add(time.Minute).Unix(),
	); err != nil {
		t.Fatal(err)
	}

	_, _, outcome := persistInTransaction(t, database, ConnectionWrite{
		Provider: "gocardless", Renewal: &id, SessionID: "req-3", BankName: "Bank", Country: "LU",
	}, twoAccounts("req3"), now.Add(2*time.Minute), newID)
	if outcome != (Outcome{Matched: 2}) {
		t.Fatalf("outcome = %+v", outcome)
	}
	restored := storedAccounts(t, database, id)
	for alias, stored := range restored {
		if stored.review || stored.absent || stored.retired || stored.key != first[alias].key ||
			stored.uid != "req3-acct-"+alias[len(alias)-1:] {
			t.Fatalf("%s = %+v", alias, stored)
		}
	}
}

func TestRenewalMarksAnAliaslessAccountReinsertedUnderANewUIDAbsent(t *testing.T) {
	t.Parallel()
	database := openPersistDatabase(t)
	newID := counter()
	now := time.Unix(1000, 0)
	id, _, _ := persistInTransaction(t, database, ConnectionWrite{
		Provider: "gocardless", SessionID: "req-1", BankName: "Bank", Country: "LU",
	}, []Account{{UID: "req1-acct", Name: "A", Currency: "EUR"}}, now, newID)

	_, _, outcome := persistInTransaction(t, database, ConnectionWrite{
		Provider: "gocardless", Renewal: &id, SessionID: "req-2", BankName: "Bank", Country: "LU",
	}, []Account{{UID: "req2-acct", Name: "A", Currency: "EUR"}}, now.Add(time.Minute), newID)
	if outcome != (Outcome{Added: 1, Absent: 1}) {
		t.Fatalf("outcome = %+v", outcome)
	}
	var absent, total int
	if err := database.QueryRowContext(
		context.Background(), "SELECT COUNT(absent_since), COUNT(*) FROM bank_accounts WHERE connection_id = ?", id[:],
	).Scan(&absent, &total); err != nil || absent != 1 || total != 2 {
		t.Fatalf("absent = %d of %d, err = %v", absent, total, err)
	}
}

func TestRenewingADisconnectedConnectionHasNoPreviousSession(t *testing.T) {
	t.Parallel()
	database := openPersistDatabase(t)
	newID := counter()
	now := time.Unix(1000, 0)
	id, _, _ := persistInTransaction(t, database, ConnectionWrite{
		Provider: "gocardless", SessionID: "req-1", BankName: "Bank", Country: "LU",
	}, nil, now, newID)
	if _, err := database.ExecContext(
		context.Background(), "UPDATE bank_connections SET eb_session_id = ?, disconnected_at = ?", DisconnectedSessionID, now.Unix(),
	); err != nil {
		t.Fatal(err)
	}

	_, previous, _ := persistInTransaction(t, database, ConnectionWrite{
		Provider: "gocardless", Renewal: &id, SessionID: "req-2", BankName: "Bank", Country: "LU",
	}, nil, now.Add(time.Minute), newID)
	if previous != "" {
		t.Fatalf("previous = %q, want none for a disconnected connection", previous)
	}
}
