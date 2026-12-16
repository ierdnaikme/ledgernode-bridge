package fetch

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/gocardless"
)

// stubGoCardless stands in for the GoCardless client and records exactly what the fetch asked for.
type stubGoCardless struct {
	mutex    sync.Mutex
	calls    []sourceCall
	response map[string]string
	failures map[string]error
	// beforeCall, when set, runs at the start of every call, before the stub answers.
	beforeCall func(accountID string)
}

func (s *stubGoCardless) Transactions(
	_ context.Context, accountID, dateFrom, dateTo string,
) (gocardless.Transactions, error) {
	if s.beforeCall != nil {
		s.beforeCall(accountID)
	}
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.calls = append(s.calls, sourceCall{AccountUID: accountID, From: dateFrom, To: dateTo})
	if err, failing := s.failures[accountID]; failing {
		return gocardless.Transactions{}, err
	}
	var parsed gocardless.Transactions
	if body, ok := s.response[accountID]; ok {
		if err := json.Unmarshal([]byte(body), &parsed); err != nil {
			return gocardless.Transactions{}, err
		}
	}

	return parsed, nil
}

func (s *stubGoCardless) callsFor(accountID string) []sourceCall {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	matching := make([]sourceCall, 0, len(s.calls))
	for _, call := range s.calls {
		if call.AccountUID == accountID {
			matching = append(matching, call)
		}
	}

	return matching
}

func gcBooked(reference, date, amount string) string {
	return `{"entryReference":"` + reference + `","bookingDate":"` + date +
		`","transactionAmount":{"amount":"` + amount + `","currency":"EUR"},"creditorName":"Grocery",` +
		`"remittanceInformationUnstructured":"CARD"}`
}

func gcBody(booked []string, pending int) string {
	body := `{"transactions":{"booked":[`
	for index, row := range booked {
		if index > 0 {
			body += ","
		}
		body += row
	}
	body += `],"pending":[`
	for index := range pending {
		if index > 0 {
			body += ","
		}
		body += `{"transactionAmount":{"amount":"-1.00","currency":"EUR"}}`
	}

	return body + `]}}`
}

// newGoCardlessFetchTest returns a harness whose connection belongs to GoCardless.
func newGoCardlessFetchTest(t testing.TB, maxHistoricalDays any) (*fetchTest, *stubGoCardless) {
	t.Helper()
	harness := newFetchTest(t)
	stub := &stubGoCardless{response: map[string]string{}, failures: map[string]error{}}
	harness.service.gocardless = stub
	if _, err := harness.database.ExecContext(context.Background(),
		"UPDATE bank_connections SET provider = 'gocardless', max_historical_days = ? WHERE id = ?",
		maxHistoricalDays, harness.connection[:],
	); err != nil {
		t.Fatal(err)
	}

	return harness, stub
}

func TestGoCardlessFetchInsertsAndCountsPending(t *testing.T) {
	t.Parallel()
	harness, stub := newGoCardlessFetchTest(t, nil)
	key := harness.addAccount(t, "gc-1", false)
	stub.response["gc-1"] = gcBody([]string{
		gcBooked("REF-1", "2026-08-06", "-12.34"),
		gcBooked("REF-2", "2026-08-05", "56.78"),
		`{"transactionAmount":{"amount":"1.00","currency":"EUR"}}`,
	}, 2)

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 2 || result.PendingSkipped != 2 || result.Unusable != 1 || result.FailureClass != "" {
		t.Fatalf("result = %+v", result)
	}
	calls := stub.callsFor("gc-1")
	if len(calls) != 1 || calls[0].From != "2026-05-09" || calls[0].To != "2026-08-07" {
		t.Fatalf("calls = %+v", calls)
	}
	if len(harness.storedRows(t, key)) != 2 {
		t.Fatal("rows were not stored")
	}
	if len(harness.source.callsFor("gc-1")) != 0 {
		t.Fatal("Enable Banking was called for a GoCardless account")
	}
}

func TestGoCardlessRefetchUnchangedAndChangedAtSource(t *testing.T) {
	t.Parallel()
	harness, stub := newGoCardlessFetchTest(t, nil)
	key := harness.addAccount(t, "gc-1", false)
	stub.response["gc-1"] = gcBody([]string{gcBooked("REF-1", "2026-08-06", "-12.34")}, 0)
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	first := harness.storedRows(t, key)

	harness.now = testNow.Add(7 * time.Hour)
	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 0 || result.Changed != 0 || result.Unchanged != 1 {
		t.Fatalf("unchanged result = %+v", result)
	}

	stub.response["gc-1"] = gcBody([]string{gcBooked("REF-1", "2026-08-06", "-15.00")}, 0)
	harness.now = testNow.Add(14 * time.Hour)
	result, err = harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 0 || result.Changed != 1 {
		t.Fatalf("changed result = %+v", result)
	}
	second := harness.storedRows(t, key)
	if len(second) != 1 || second[0].Digest == first[0].Digest {
		t.Fatalf("rows = %+v", second)
	}
}

func TestGoCardlessFetchCountsRowsOutsideTheWindow(t *testing.T) {
	t.Parallel()
	harness, stub := newGoCardlessFetchTest(t, nil)
	key := harness.addAccount(t, "gc-1", false)
	stub.response["gc-1"] = gcBody([]string{
		gcBooked("OLD", "2026-01-01", "-1.00"),
		gcBooked("FUTURE", "2026-08-08", "-2.00"),
		gcBooked("IN", "2026-08-07", "-3.00"),
	}, 0)

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 1 || result.OutOfWindow != 2 {
		t.Fatalf("result = %+v", result)
	}
	if rows := harness.storedRows(t, key); len(rows) != 1 || rows[0].Identity != "IN" {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestGoCardlessWindowIsClampedToTheGrantedHistory(t *testing.T) {
	t.Parallel()
	harness, stub := newGoCardlessFetchTest(t, 90)
	harness.addAccount(t, "gc-1", false)
	if err := harness.service.UpdateSchedule(context.Background(), 24*time.Hour, 365); err != nil {
		t.Fatal(err)
	}

	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	// today - (90 - 1) days, not today - 90.
	calls := stub.callsFor("gc-1")
	if len(calls) != 1 || calls[0].From != "2026-05-10" || calls[0].To != "2026-08-07" {
		t.Fatalf("calls = %+v", calls)
	}
}

func TestGoCardlessConsentExpiredStopsTheConnection(t *testing.T) {
	t.Parallel()
	harness, stub := newGoCardlessFetchTest(t, nil)
	harness.addAccount(t, "gc-1", false)
	harness.addAccount(t, "gc-2", false)
	stub.failures["gc-1"] = gocardless.ErrConsentExpired
	stub.failures["gc-2"] = gocardless.ErrConsentExpired

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.FailureClass != "consent_expired" {
		t.Fatalf("result = %+v", result)
	}
	if len(stub.calls) != 1 {
		t.Fatalf("a consent failure must stop the connection, calls = %+v", stub.calls)
	}
}

func TestGoCardlessNoLongerSharedAccountIsSkippedInsteadOfStoppingTheConnection(t *testing.T) {
	t.Parallel()
	harness, stub := newGoCardlessFetchTest(t, nil)
	// A renewal that no longer carries this account marks it absent and leaves the UID of the
	// deleted requisition behind; GoCardless would answer that UID with a consent failure.
	stale := harness.addAccount(t, "gc-stale", false)
	if _, err := harness.database.ExecContext(context.Background(),
		"UPDATE bank_accounts SET absent_since = ? WHERE source_account_key = ?", testNow.Unix(), stale[:],
	); err != nil {
		t.Fatal(err)
	}
	key := harness.addAccount(t, "gc-1", false)
	stub.failures["gc-stale"] = gocardless.ErrConsentExpired
	stub.response["gc-1"] = gcBody([]string{gcBooked("REF-1", "2026-08-06", "-12.34")}, 0)

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	// An absent account is not pending review: the card shows it as no longer shared.
	if result.Accounts != 1 || result.SkippedForReview != 0 || result.Inserted != 1 || result.FailureClass != "" {
		t.Fatalf("result = %+v", result)
	}
	if len(stub.callsFor("gc-stale")) != 0 {
		t.Fatal("an account that is no longer shared must not be requested")
	}
	if len(harness.storedRows(t, key)) != 1 {
		t.Fatal("the remaining account was not fetched")
	}
	statuses, err := harness.service.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if status := statuses[harness.connectionID()]; status.LastClass != "ok" {
		t.Fatalf("status = %+v", status)
	}
}

func TestConnectionWhoseAccountsAreAllNoLongerSharedHasNoAccounts(t *testing.T) {
	t.Parallel()
	harness, stub := newGoCardlessFetchTest(t, nil)
	stale := harness.addAccount(t, "gc-stale", false)
	if _, err := harness.database.ExecContext(context.Background(),
		"UPDATE bank_accounts SET absent_since = ? WHERE source_account_key = ?", testNow.Unix(), stale[:],
	); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); !errors.Is(err, ErrNoAccounts) {
		t.Fatalf("err = %v", err)
	}
	if len(stub.callsFor("gc-stale")) != 0 {
		t.Fatal("an account that is no longer shared must not be requested")
	}
}

type connectionStatus struct {
	session   string
	lastClass sql.NullString
	lastAt    sql.NullInt64
	nextAt    sql.NullInt64
}

func (h *fetchTest) connectionStatus(t testing.TB) connectionStatus {
	t.Helper()
	var status connectionStatus
	if err := h.database.QueryRowContext(context.Background(), `
		SELECT eb_session_id, last_fetch_class, last_fetch_at, next_fetch_at
		FROM bank_connections WHERE id = ?
	`, h.connection[:]).Scan(&status.session, &status.lastClass, &status.lastAt, &status.nextAt); err != nil {
		t.Fatal(err)
	}

	return status
}

// A renewal that commits while a fetch runs replaces the provider authorization, so the accounts the
// fetch still has to read belong to the old one and fail. That failure is audit data for the
// attempt, but it must not overwrite the status the renewal gave the connection.
func TestFetchStraddlingARenewalLeavesTheRenewedConnectionStatusAlone(t *testing.T) {
	t.Parallel()
	harness, stub := newGoCardlessFetchTest(t, nil)
	harness.addAccount(t, "gc-1", false)
	harness.addAccount(t, "gc-2", false)
	if _, err := harness.database.ExecContext(context.Background(),
		"UPDATE bank_connections SET last_fetch_class = 'ok', last_fetch_at = 100 WHERE id = ?", harness.connection[:],
	); err != nil {
		t.Fatal(err)
	}
	before := harness.connectionStatus(t)
	stub.failures["gc-1"] = gocardless.ErrConsentExpired
	stub.failures["gc-2"] = gocardless.ErrConsentExpired
	stub.beforeCall = func(string) {
		// What a committed renewal does to the connection row.
		if _, err := harness.database.ExecContext(context.Background(), `
			UPDATE bank_connections SET eb_session_id = 'session-renewed', next_fetch_at = NULL WHERE id = ?
		`, harness.connection[:]); err != nil {
			t.Error(err)
		}
	}

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.FailureClass != "consent_expired" {
		t.Fatalf("result = %+v", result)
	}
	outcome, class, err := harness.service.lastAttempt(context.Background(), harness.connection)
	if err != nil || outcome != "failed" || class.String != "consent_expired" {
		t.Fatalf("attempt = %q %v, %v", outcome, class, err)
	}
	after := harness.connectionStatus(t)
	if after.session != "session-renewed" || after.lastClass != before.lastClass ||
		after.lastAt != before.lastAt || after.nextAt.Valid {
		t.Fatalf("status = %+v, before the fetch %+v", after, before)
	}

	// With the schedule cleared the connection is due again, once, with fresh account UIDs.
	stub.beforeCall = nil
	stub.failures = map[string]error{}
	due, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil || due.FailureClass != "" {
		t.Fatalf("due = %+v, %v", due, err)
	}
	if status := harness.connectionStatus(t); status.lastClass.String != "ok" || !status.nextAt.Valid {
		t.Fatalf("status after the next fetch = %+v", status)
	}
}

func TestFetchWithoutARenewalStillRecordsConsentExpiredOnTheConnection(t *testing.T) {
	t.Parallel()
	harness, stub := newGoCardlessFetchTest(t, nil)
	harness.addAccount(t, "gc-1", false)
	stub.failures["gc-1"] = gocardless.ErrConsentExpired

	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	status := harness.connectionStatus(t)
	if status.lastClass.String != "consent_expired" || !status.lastAt.Valid || !status.nextAt.Valid {
		t.Fatalf("status = %+v", status)
	}
}

func TestGoCardlessUsageLimitStopsTheConnection(t *testing.T) {
	t.Parallel()
	harness, stub := newGoCardlessFetchTest(t, nil)
	harness.addAccount(t, "gc-1", false)
	harness.addAccount(t, "gc-2", false)
	stub.failures["gc-1"] = gocardless.ErrUsageLimit
	stub.failures["gc-2"] = gocardless.ErrUsageLimit

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.FailureClass != "usage_limit" || len(stub.calls) != 1 {
		t.Fatalf("result = %+v, calls = %+v", result, stub.calls)
	}
}

func TestGoCardlessRateCapIsSharedWithPhoneJobs(t *testing.T) {
	t.Parallel()
	harness, stub := newGoCardlessFetchTest(t, nil)
	harness.addAccount(t, "gc-1", false)
	for range MaximumAttemptsPerDay - 1 {
		if _, err := harness.service.PhoneFetch(context.Background(), harness.deadline()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.service.Fetch(
		context.Background(), harness.connectionID(), true,
	); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("error = %v", err)
	}
	if len(stub.callsFor("gc-1")) != MaximumAttemptsPerDay {
		t.Fatalf("calls = %d", len(stub.callsFor("gc-1")))
	}
}
