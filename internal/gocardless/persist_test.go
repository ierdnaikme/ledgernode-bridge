package gocardless

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
)

// countingReader returns distinct bytes so generated connection and account keys never collide.
type countingReader struct{ next byte }

func (r *countingReader) Read(p []byte) (int, error) {
	for i := range p {
		r.next++
		p[i] = r.next
	}

	return len(p), nil
}

// seedConnection stores a GoCardless connection holding one account per UID, each carrying the
// aliases of the mock's default account, and returns the connection ID and the account keys.
func (f *authFixture) seedConnection(t *testing.T, session string, uids ...string) (string, [][16]byte) {
	t.Helper()
	f.service.random = &countingReader{next: 100}
	ctx := context.Background()
	transaction, err := f.database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = transaction.Rollback() }()
	days := 90
	connectionID, _, err := banking.UpsertConnection(ctx, transaction, banking.ConnectionWrite{
		Provider: providerGoCardless, SessionID: session, BankName: "Bank LU", Country: "LU",
		InstitutionID: "BANK_LU", MaxHistoricalDays: &days, ValidUntil: authNow.Add(time.Hour),
	}, authNow, f.service.randomUUID)
	if err != nil {
		t.Fatal(err)
	}
	metadata := AccountMetadata{IBAN: "LU280019400644750000"}
	details := AccountDetails{Account: DetailsAccount{IBAN: "LU28 0019 4006 4475 0000", Currency: "EUR", Name: "Current"}}
	// Persisted together against an empty connection, so seeded accounts may share an alias.
	var seeded []banking.Account
	for _, uid := range uids {
		seeded = append(seeded, buildAccount(uid, metadata, details))
	}
	if _, err := banking.PersistAccounts(ctx, transaction, connectionID, seeded, authNow, f.service.randomUUID); err != nil {
		t.Fatal(err)
	}
	if err := transaction.Commit(); err != nil {
		t.Fatal(err)
	}
	rows, err := f.database.QueryContext(context.Background(), "SELECT source_account_key FROM bank_accounts ORDER BY created_at, rowid")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var keys [][16]byte
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var key [16]byte
		copy(key[:], raw)
		keys = append(keys, key)
	}

	return envelope.FormatUUID(connectionID), keys
}

func (f *authFixture) renew(t *testing.T, connectionID string) (AuthorizationResult, error) {
	t.Helper()
	f.service.random = &countingReader{next: 7}
	if _, err := f.service.StartAuthorization(context.Background(), "BANK_LU", "LU", connectionID); err != nil {
		t.Fatal(err)
	}
	f.service.random = &countingReader{next: 200}

	return f.service.CompleteAuthorization(context.Background(), encodeToken(startedStateBytes(7)))
}

// startedStateBytes is the state a countingReader starting at seed produces first.
func startedStateBytes(seed byte) []byte {
	out := make([]byte, stateBytes)
	for i := range out {
		out[i] = seed + byte(i) + 1
	}

	return out
}

func (f *authFixture) accountRows(t *testing.T) map[string]struct {
	key    [16]byte
	review bool
} {
	t.Helper()
	rows, err := f.database.QueryContext(context.Background(), "SELECT eb_account_uid, source_account_key, needs_review FROM bank_accounts")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]struct {
		key    [16]byte
		review bool
	}{}
	for rows.Next() {
		var uid string
		var raw []byte
		var review int
		if err := rows.Scan(&uid, &raw, &review); err != nil {
			t.Fatal(err)
		}
		var key [16]byte
		copy(key[:], raw)
		out[uid] = struct {
			key    [16]byte
			review bool
		}{key, review == 1}
	}

	return out
}

func (f *authFixture) count(t *testing.T, table string) int {
	t.Helper()
	var n int
	if err := f.database.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil {
		t.Fatal(err)
	}

	return n
}

func TestCompleteAuthorizationPersistsANewConnection(t *testing.T) {
	f := startedFixture(t)
	result, err := f.service.CompleteAuthorization(context.Background(), callbackState)
	if err != nil {
		t.Fatal(err)
	}
	if result.BankName != "Bank LU" || result.Country != "LU" || result.Accounts != 1 || result.Added != 1 ||
		result.ValidUntil == nil || !result.ValidUntil.Equal(authNow.AddDate(0, 0, 180)) {
		t.Fatalf("result = %+v", result)
	}
	var provider, session, institution string
	var days, validUntil int64
	if err := f.database.QueryRowContext(context.Background(), `SELECT provider, eb_session_id, institution_id, max_historical_days, valid_until
		FROM bank_connections`).Scan(&provider, &session, &institution, &days, &validUntil); err != nil {
		t.Fatal(err)
	}
	if provider != "gocardless" || session != "req-1" || institution != "BANK_LU" || days != 730 ||
		validUntil != authNow.AddDate(0, 0, 180).Unix() {
		t.Fatalf("connection = %s %s %s %d %d", provider, session, institution, days, validUntil)
	}
	if got := f.deletes(); len(got) != 0 {
		t.Fatalf("deletes = %v", got)
	}
}

func TestCompleteAuthorizationRenewalKeepsSourceKeys(t *testing.T) {
	f := newAuthFixture(t, "https://connector.example.com")
	connectionID, keys := f.seedConnection(t, "req-old", "old-acc")
	result, err := f.renew(t, connectionID)
	if err != nil {
		t.Fatal(err)
	}
	if result.ConnectionID != connectionID || result.Matched != 1 || result.Added != 0 || result.NeedsReview != 0 {
		t.Fatalf("result = %+v", result)
	}
	rows := f.accountRows(t)
	if len(rows) != 1 || rows["acc-1"].key != keys[0] {
		t.Fatalf("rows = %+v keys = %x", rows, keys)
	}
	if f.count(t, "bank_connections") != 1 {
		t.Fatal("renewal created a second connection")
	}
	var session string
	if err := f.database.QueryRowContext(context.Background(), "SELECT eb_session_id FROM bank_connections").Scan(&session); err != nil || session != "req-1" {
		t.Fatalf("session = %q err = %v", session, err)
	}
	if got := f.deletes(); len(got) != 1 || got[0] != "DELETE /api/v2/requisitions/req-old/" {
		t.Fatalf("deletes = %v", got)
	}
}

func TestCompleteAuthorizationAmbiguousAliasGoesToReview(t *testing.T) {
	f := newAuthFixture(t, "https://connector.example.com")
	connectionID, keys := f.seedConnection(t, "req-old", "old-a", "old-b")
	result, err := f.renew(t, connectionID)
	if err != nil {
		t.Fatal(err)
	}
	if result.NeedsReview != 1 || result.Matched != 0 || result.Added != 0 {
		t.Fatalf("result = %+v", result)
	}
	rows := f.accountRows(t)
	if len(rows) != 2 || !rows["old-a"].review || !rows["old-b"].review ||
		rows["old-a"].key != keys[0] || rows["old-b"].key != keys[1] {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestCompleteAuthorizationReconnectsADisconnectedConnection(t *testing.T) {
	f := newAuthFixture(t, "https://connector.example.com")
	connectionID, _ := f.seedConnection(t, "req-old", "old-acc")
	// What a real disconnect leaves behind: the session column holds the placeholder, not a
	// requisition ID.
	if _, err := f.database.ExecContext(
		context.Background(), "UPDATE bank_connections SET eb_session_id = ?, disconnected_at = ?, revocation_confirmed = 1, next_fetch_at = ?",
		banking.DisconnectedSessionID, authNow.Unix(), authNow.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.renew(t, connectionID); err != nil {
		t.Fatal(err)
	}
	if got := f.deletes(); len(got) != 0 {
		t.Fatalf("reconnecting deleted %v", got)
	}
	var disconnected, confirmed, next any
	if err := f.database.QueryRowContext(context.Background(), "SELECT disconnected_at, revocation_confirmed, next_fetch_at FROM bank_connections").
		Scan(&disconnected, &confirmed, &next); err != nil {
		t.Fatal(err)
	}
	if disconnected != nil || confirmed != int64(0) || next != nil {
		t.Fatalf("connection = %v %v %v", disconnected, confirmed, next)
	}
}

func TestCompleteAuthorizationPersistenceFailureLeavesNothing(t *testing.T) {
	f := startedFixture(t)
	f.mock.readRequisition = `{"id":"req-1","status":"LN","accounts":["acc-1","acc-1"],"link":"https://ob.example.com/start/abc","agreement":"agr-1","institution_id":"BANK_LU"}`
	if _, err := f.service.CompleteAuthorization(context.Background(), callbackState); !errors.Is(err, ErrMalformedResponse) {
		t.Fatalf("err = %v", err)
	}
	if f.count(t, "bank_connections") != 0 || f.count(t, "bank_accounts") != 0 {
		t.Fatal("a failed completion left rows")
	}
	if got := f.deletes(); len(got) != 1 || got[0] != "DELETE /api/v2/requisitions/req-1/" {
		t.Fatalf("deletes = %v", got)
	}
	if rows := f.states(t); rows[0].status != "failed" {
		t.Fatalf("states = %+v", rows)
	}
}

func TestCompleteAuthorizationRenewalFailureKeepsThePreviousRequisition(t *testing.T) {
	f := newAuthFixture(t, "https://connector.example.com")
	connectionID, _ := f.seedConnection(t, "req-old", "old-acc")
	f.mock.metadata = []string{`{"id":"acc-1","status":"ERROR"}`}
	if _, err := f.renew(t, connectionID); !errors.Is(err, ErrConsentExpired) {
		t.Fatalf("err = %v", err)
	}
	if got := f.deletes(); len(got) != 1 || got[0] != "DELETE /api/v2/requisitions/req-1/" {
		t.Fatalf("deletes = %v", got)
	}
	var session string
	if err := f.database.QueryRowContext(context.Background(), "SELECT eb_session_id FROM bank_connections").Scan(&session); err != nil || session != "req-old" {
		t.Fatalf("session = %q err = %v", session, err)
	}
}
