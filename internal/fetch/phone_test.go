package fetch

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
)

// A phone-authorized pass is the only remaining unattended entry point. These tests hold it to the
// bounded contract: at most eight connections, least-recently-contacted first, honest incompleteness,
// and a rolling cap that counts bank contacts rather than intentions.

func (h *fetchTest) deadline() time.Time {
	return h.now.Add(13*time.Minute + 30*time.Second)
}

func (h *fetchTest) attemptTriggers(t testing.TB) []string {
	t.Helper()
	rows, err := h.database.QueryContext(context.Background(),
		`SELECT trigger_kind FROM fetch_attempts ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	triggers := make([]string, 0, 4)
	for rows.Next() {
		var trigger string
		if err := rows.Scan(&trigger); err != nil {
			t.Fatal(err)
		}
		triggers = append(triggers, trigger)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	return triggers
}

func TestPhoneFetchRunsEveryEligibleConnection(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	first := harness.addAccount(t, "acc-1", false)
	second := harness.addConnection(t, "Second Bank", "FI")
	harness.addAccountTo(t, second, "acc-2", false)
	harness.source.transactions["acc-1"] = []eb.Transaction{bookedTransaction("ref-1", "12.34")}
	harness.source.transactions["acc-2"] = []eb.Transaction{bookedTransaction("ref-2", "56.78")}

	outcome, err := harness.service.PhoneFetch(context.Background(), harness.deadline())
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Eligible != 2 || outcome.Selected != 2 || outcome.Completed != 2 {
		t.Fatalf("outcome = %+v", outcome)
	}
	if outcome.Incomplete {
		t.Fatal("a complete pass reported incomplete work")
	}
	if rows := harness.storedRows(t, first); len(rows) != 1 {
		t.Fatalf("stored rows = %d", len(rows))
	}
	for _, trigger := range harness.attemptTriggers(t) {
		if trigger != triggerPhoneAuthorized {
			t.Fatalf("attempt trigger = %q", trigger)
		}
	}
}

func TestPhoneFetchTruncatesToTheBatchLimitAndRotatesNextTime(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	harness.addAccount(t, "acc-0", false)
	// Nine eligible connections: one more than a single job may take.
	for index := 1; index < PhoneBatchLimit+1; index++ {
		connection := harness.addConnection(t, "Bank", "FI")
		harness.addAccountTo(t, connection, "acc-"+string(rune('a'+index)), false)
	}

	first, err := harness.service.PhoneFetch(context.Background(), harness.deadline())
	if err != nil {
		t.Fatal(err)
	}
	if first.Eligible != PhoneBatchLimit+1 || first.Selected != PhoneBatchLimit {
		t.Fatalf("first outcome = %+v", first)
	}
	if !first.Incomplete {
		t.Fatal("a truncated batch must report incomplete work")
	}

	// The connection the first job never reached has no provider contact at all, so it sorts ahead
	// of every connection that was just completed.
	contacted := harness.contactedConnections(t)
	if len(contacted) != PhoneBatchLimit {
		t.Fatalf("contacted connections = %d", len(contacted))
	}
	eligible, err := harness.service.eligibleConnections(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, marked := contacted[envelope.FormatUUID(eligible[0])]; marked {
		t.Fatal("an already contacted connection sorted ahead of an unvisited one")
	}
}

func (h *fetchTest) contactedConnections(t testing.TB) map[string]struct{} {
	t.Helper()
	rows, err := h.database.QueryContext(context.Background(), `
		SELECT DISTINCT connection_id FROM fetch_attempts WHERE provider_contacted_at IS NOT NULL
	`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	contacted := make(map[string]struct{}, 8)
	for rows.Next() {
		var identifier []byte
		if err := rows.Scan(&identifier); err != nil {
			t.Fatal(err)
		}
		var connectionID [16]byte
		copy(connectionID[:], identifier)
		contacted[envelope.FormatUUID(connectionID)] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	return contacted
}

func TestPhoneFetchReportsTheLocalRateCap(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	harness.addAccount(t, "acc-1", false)
	for range MaximumAttemptsPerDay {
		if _, err := harness.service.PhoneFetch(context.Background(), harness.deadline()); err != nil {
			t.Fatal(err)
		}
	}

	outcome, err := harness.service.PhoneFetch(context.Background(), harness.deadline())
	if err != nil {
		t.Fatal(err)
	}
	if outcome.RateLimited != 1 || outcome.Completed != 0 || !outcome.Incomplete {
		t.Fatalf("outcome = %+v", outcome)
	}
}

func TestPhoneFetchDoesNotConsumeTheCapWithoutContactingTheBank(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	// A connection with no accounts is never dispatched to the provider, so it must not consume a
	// slot in the rolling cap however often a phone asks.
	for range MaximumAttemptsPerDay + 2 {
		if _, err := harness.service.PhoneFetch(context.Background(), harness.deadline()); err != nil {
			t.Fatal(err)
		}
	}
	var marked int
	if err := harness.database.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM fetch_attempts WHERE provider_contacted_at IS NOT NULL`,
	).Scan(&marked); err != nil {
		t.Fatal(err)
	}
	if marked != 0 {
		t.Fatalf("provider contacts recorded without a dispatch = %d", marked)
	}

	// Once the connection has an account, the cap starts from a clean slate.
	harness.addAccount(t, "acc-1", false)
	outcome, err := harness.service.PhoneFetch(context.Background(), harness.deadline())
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Completed != 1 || outcome.RateLimited != 0 {
		t.Fatalf("outcome = %+v", outcome)
	}
}

func TestPhoneFetchReportsProviderFailuresAsIncomplete(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	harness.addAccount(t, "acc-1", false)
	harness.source.failures["acc-1"] = eb.ErrBankUnavailable

	outcome, err := harness.service.PhoneFetch(context.Background(), harness.deadline())
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Completed != 0 || !outcome.Incomplete || len(outcome.Failures) != 1 {
		t.Fatalf("outcome = %+v", outcome)
	}
	if outcome.Failures[0] != eb.FailureClass(eb.ErrBankUnavailable) {
		t.Fatalf("failure class = %q", outcome.Failures[0])
	}
	// A dispatched attempt consumes a cap slot even when the bank rejects it.
	var marked int
	if err := harness.database.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM fetch_attempts WHERE provider_contacted_at IS NOT NULL`,
	).Scan(&marked); err != nil {
		t.Fatal(err)
	}
	if marked != 1 {
		t.Fatalf("marked attempts = %d", marked)
	}
}

func TestPhoneFetchStopsAtTheAbsoluteDeadline(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	harness.addAccount(t, "acc-1", false)

	outcome, err := harness.service.PhoneFetch(context.Background(), harness.now)
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Selected != 1 || outcome.Completed != 0 || !outcome.Incomplete {
		t.Fatalf("outcome = %+v", outcome)
	}
	if len(harness.source.calls) != 0 {
		t.Fatalf("provider calls after the deadline = %d", len(harness.source.calls))
	}
}

func TestPhoneFetchSkipsDisconnectedConnections(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	harness.addAccount(t, "acc-1", false)
	if _, err := harness.database.ExecContext(context.Background(),
		`UPDATE bank_connections SET disconnected_at = ? WHERE id = ?`,
		harness.now.Unix(), harness.connection[:],
	); err != nil {
		t.Fatal(err)
	}

	outcome, err := harness.service.PhoneFetch(context.Background(), harness.deadline())
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Eligible != 0 || outcome.Selected != 0 || outcome.Incomplete {
		t.Fatalf("outcome = %+v", outcome)
	}
}

func TestConnectionShareStaysInsideItsBounds(t *testing.T) {
	t.Parallel()
	cases := []struct {
		connections int
		budget      time.Duration
		want        time.Duration
	}{
		{connections: 1, budget: PhoneFetchBudget, want: PhoneConnectionBudget},
		{connections: 8, budget: PhoneFetchBudget, want: PhoneConnectionFloor},
		{connections: 4, budget: PhoneFetchBudget, want: PhoneConnectionBudget},
		{connections: 2, budget: 2 * time.Minute, want: PhoneConnectionFloor},
		{connections: 4, budget: 30 * time.Second, want: 30 * time.Second},
	}
	for _, item := range cases {
		if got := connectionShare(item.connections, item.budget); got != item.want {
			t.Fatalf("share(%d, %s) = %s, want %s", item.connections, item.budget, got, item.want)
		}
	}
}

func TestPhoneFetchIsCancelledWithItsContext(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	harness.addAccount(t, "acc-1", false)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	outcome, err := harness.service.PhoneFetch(ctx, harness.deadline())
	if err != nil && !isCancellation(err) {
		t.Fatalf("cancelled pass error = %v", err)
	}
	if !outcome.Incomplete && outcome.Completed != 0 {
		t.Fatalf("outcome = %+v", outcome)
	}
}

func isCancellation(err error) bool {
	return err != nil && (errors.Is(err, context.Canceled) ||
		errors.Is(err, sql.ErrConnDone) ||
		errors.Is(err, context.Cause(context.Background())) ||
		containsCancelled(err.Error()))
}

func containsCancelled(message string) bool {
	for index := 0; index+len("context canceled") <= len(message); index++ {
		if message[index:index+len("context canceled")] == "context canceled" {
			return true
		}
	}

	return false
}
