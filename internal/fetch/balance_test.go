package fetch

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gocardless"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
)

// balanceAnswers scripts what a provider's balances endpoint answers, per account UID.
type balanceAnswers struct {
	mutex    sync.Mutex
	balances map[string]*banking.Balance
	errs     map[string]error
	calls    []string
}

func newBalanceAnswers() *balanceAnswers {
	return &balanceAnswers{balances: map[string]*banking.Balance{}, errs: map[string]error{}}
}

func (a *balanceAnswers) answer(uid string) (*banking.Balance, error) {
	a.mutex.Lock()
	defer a.mutex.Unlock()
	a.calls = append(a.calls, uid)
	if err, failing := a.errs[uid]; failing {
		return nil, err
	}

	return a.balances[uid], nil
}

func (a *balanceAnswers) callCount() int {
	a.mutex.Lock()
	defer a.mutex.Unlock()

	return len(a.calls)
}

type balanceStubEB struct {
	*stubSource
	answers *balanceAnswers
}

func (s balanceStubEB) Balances(_ context.Context, uid, _ string) (*banking.Balance, error) {
	return s.answers.answer(uid)
}

type balanceStubGC struct {
	*stubGoCardless
	answers *balanceAnswers
}

func (s balanceStubGC) Balances(_ context.Context, uid, _ string) (*banking.Balance, error) {
	return s.answers.answer(uid)
}

func (h *fetchTest) balancesOn(t testing.TB, on bool) {
	t.Helper()
	value := "0"
	if on {
		value = "1"
	}
	if err := state.SetSetting(context.Background(), h.database, state.IncludeBalancesKey, value, testNow); err != nil {
		t.Fatal(err)
	}
}

func newEBBalanceTest(t testing.TB) (*fetchTest, *balanceAnswers) {
	t.Helper()
	harness := newFetchTest(t)
	answers := newBalanceAnswers()
	harness.service.source = balanceStubEB{harness.source, answers}
	harness.balancesOn(t, true)

	return harness, answers
}

type storedBalance struct {
	Amount, Side, Currency, Date string
	Revision, FetchedAt          int64
}

func (h *fetchTest) storedBalance(t testing.TB, key [16]byte) (storedBalance, bool) {
	t.Helper()
	var stored storedBalance
	err := h.database.QueryRowContext(context.Background(), `
		SELECT amount_text, credit_debit, currency, reference_date, change_revision, fetched_at
		FROM account_balances WHERE source_account_key = ?
	`, key[:]).Scan(&stored.Amount, &stored.Side, &stored.Currency, &stored.Date, &stored.Revision, &stored.FetchedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return storedBalance{}, false
	}
	if err != nil {
		t.Fatal(err)
	}

	return stored, true
}

func balanceOf(amount, side, date string) *banking.Balance {
	return &banking.Balance{Amount: amount, CreditDebit: side, Currency: "EUR", ReferenceDate: date}
}

func TestBalanceIsStoredAndOnlyChangesBumpTheRevision(t *testing.T) {
	t.Parallel()
	harness, answers := newEBBalanceTest(t)
	key := harness.addAccount(t, "uid-1", false)
	harness.source.transactions["uid-1"] = []eb.Transaction{bookedTransaction("REF-1", "12.34")}
	answers.balances["uid-1"] = balanceOf("100.00", "credit", "2026-08-06")
	fetch := func() Result {
		t.Helper()
		result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
		if err != nil {
			t.Fatal(err)
		}

		return result
	}
	// A fetch is capped at four a day, so open the window between runs by moving the clock.
	advance := func() { harness.now = harness.now.Add(7 * time.Hour) }

	if result := fetch(); result.BalancesSkipped != 0 || result.Inserted != 1 {
		t.Fatalf("result = %+v", result)
	}
	first, ok := harness.storedBalance(t, key)
	if !ok || first.Amount != "100.00" || first.Side != "credit" || first.Revision != 1 {
		t.Fatalf("first = %+v, %v", first, ok)
	}

	advance()
	fetch()
	same, _ := harness.storedBalance(t, key)
	if same.Revision != 1 || same.FetchedAt <= first.FetchedAt {
		t.Fatalf("an unchanged balance must keep its revision and refresh fetched_at: %+v", same)
	}

	advance()
	answers.balances["uid-1"] = balanceOf("90.00", "credit", "2026-08-06")
	fetch()
	if changed, _ := harness.storedBalance(t, key); changed.Revision != 2 || changed.Amount != "90.00" {
		t.Fatalf("a changed amount = %+v", changed)
	}

	advance()
	answers.balances["uid-1"] = balanceOf("90.00", "credit", "2026-08-07")
	fetch()
	if moved, _ := harness.storedBalance(t, key); moved.Revision != 3 || moved.Date != "2026-08-07" {
		t.Fatalf("a changed reference date = %+v", moved)
	}

	advance()
	answers.balances["uid-1"] = balanceOf("90.00", "debit", "2026-08-07")
	fetch()
	if flipped, _ := harness.storedBalance(t, key); flipped.Revision != 4 || flipped.Side != "debit" {
		t.Fatalf("a flipped side = %+v", flipped)
	}
}

func TestBalancesAreNotReadUnlessTheAdministratorTurnedThemOn(t *testing.T) {
	t.Parallel()
	for _, on := range []bool{false, true} {
		harness, answers := newEBBalanceTest(t)
		harness.balancesOn(t, on)
		key := harness.addAccount(t, "uid-1", false)
		answers.balances["uid-1"] = balanceOf("1.00", "credit", "2026-08-06")
		if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
			t.Fatal(err)
		}
		_, stored := harness.storedBalance(t, key)
		if stored != on || (answers.callCount() == 1) != on {
			t.Fatalf("setting %v: stored %v, calls %d", on, stored, answers.callCount())
		}
	}
	harness, answers := newEBBalanceTest(t)
	if _, err := harness.database.ExecContext(context.Background(), "DELETE FROM settings WHERE key = ?", state.IncludeBalancesKey); err != nil {
		t.Fatal(err)
	}
	harness.addAccount(t, "uid-1", false)
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil || answers.callCount() != 0 {
		t.Fatalf("a missing setting is off: %v, %d calls", err, answers.callCount())
	}
}

// Every balance failure — including the ones that look like consent or credential trouble on any
// other endpoint — is skip-only: transactions stay committed and the connection stays healthy.
func TestEveryBalanceFailureIsSkipOnlyAndLeavesTheConnectionHealthy(t *testing.T) {
	t.Parallel()
	failures := map[string]error{
		"403 unavailable":  banking.ErrBalanceUnavailable,
		"consent expired":  banking.ErrConsentExpired,
		"invalid cred":     banking.ErrInvalidCredential,
		"rate limited":     banking.ErrRateLimited,
		"usage limit":      banking.ErrUsageLimit,
		"malformed":        banking.ErrMalformedResponse,
		"unusable balance": banking.ErrUnusableBalance,
		"network":          banking.ErrNetwork,
		"too large":        banking.ErrResponseTooLarge,
		"bank down":        banking.ErrBankUnavailable,
		"not configured":   banking.ErrNotConfigured,
	}
	for name, failure := range failures {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			harness, answers := newEBBalanceTest(t)
			key := harness.addAccount(t, "uid-1", false)
			harness.source.transactions["uid-1"] = []eb.Transaction{bookedTransaction("REF-1", "12.34")}
			answers.errs["uid-1"] = failure
			if _, err := harness.database.ExecContext(context.Background(),
				"UPDATE bank_connections SET last_fetch_class = 'ok' WHERE id = ?", harness.connection[:]); err != nil {
				t.Fatal(err)
			}

			result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
			if err != nil {
				t.Fatalf("a balance failure failed the fetch: %v", err)
			}
			if result.FailureClass != "" || result.Inserted != 1 || result.BalancesSkipped != 1 {
				t.Fatalf("result = %+v", result)
			}
			if rows := harness.storedRows(t, key); len(rows) != 1 {
				t.Fatalf("transactions were not committed: %+v", rows)
			}
			if harness.watermark(t, key) == "" {
				t.Fatal("the watermark did not advance")
			}
			if _, stored := harness.storedBalance(t, key); stored {
				t.Fatal("a failed balance was stored")
			}
			status := harness.connectionStatus(t)
			if status.lastClass.String != "ok" && status.lastClass.String != "" {
				t.Fatalf("connection class = %q, want a healthy fetch", status.lastClass.String)
			}
			var outcome string
			var class sql.NullString
			if err := harness.database.QueryRowContext(context.Background(),
				"SELECT outcome, failure_class FROM fetch_attempts ORDER BY id DESC LIMIT 1").Scan(&outcome, &class); err != nil {
				t.Fatal(err)
			}
			if outcome != "ok" || class.Valid {
				t.Fatalf("attempt = %q %v, want ok with no failure class", outcome, class)
			}
		})
	}
}

func TestARateLimitStopsBalanceReadsForTheRestOfTheRunButNotTransactions(t *testing.T) {
	t.Parallel()
	harness, answers := newEBBalanceTest(t)
	keys := []([16]byte){harness.addAccount(t, "uid-1", false), harness.addAccount(t, "uid-2", false)}
	for _, uid := range []string{"uid-1", "uid-2"} {
		harness.source.transactions[uid] = []eb.Transaction{bookedTransaction("REF-"+uid, "1.00")}
		answers.balances[uid] = balanceOf("5.00", "credit", "2026-08-06")
	}
	answers.errs["uid-1"] = banking.ErrRateLimited

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil || result.Accounts != 2 || result.Inserted != 2 || result.FailureClass != "" {
		t.Fatalf("result = %+v, %v", result, err)
	}
	if answers.callCount() != 1 {
		t.Fatalf("balance calls = %d, want 1 (the run stops asking after a rate limit)", answers.callCount())
	}
	for _, key := range keys {
		if _, stored := harness.storedBalance(t, key); stored {
			t.Fatal("no balance should be stored in a rate-limited run")
		}
	}
}

func TestOnlyTheAccountWhoseBalanceFailedLosesIt(t *testing.T) {
	t.Parallel()
	harness, answers := newEBBalanceTest(t)
	first := harness.addAccount(t, "uid-1", false)
	second := harness.addAccount(t, "uid-2", false)
	answers.errs["uid-1"] = banking.ErrBalanceUnavailable
	answers.balances["uid-2"] = balanceOf("7.00", "debit", "2026-08-06")

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil || result.BalancesSkipped != 1 {
		t.Fatalf("result = %+v, %v", result, err)
	}
	if _, stored := harness.storedBalance(t, first); stored {
		t.Fatal("the failing account stored a balance")
	}
	if got, stored := harness.storedBalance(t, second); !stored || got.Amount != "7.00" || got.Side != "debit" {
		t.Fatalf("the healthy account lost its balance: %+v", got)
	}
}

func TestAnUnexportableBalanceFromASourceIsRefusedBeforeItIsStored(t *testing.T) {
	t.Parallel()
	harness, answers := newEBBalanceTest(t)
	key := harness.addAccount(t, "uid-1", false)
	for _, bad := range []*banking.Balance{
		{Amount: "-1.00", CreditDebit: "credit", Currency: "EUR", ReferenceDate: "2026-08-06"},
		{Amount: "1.00", CreditDebit: "credit", Currency: "USD", ReferenceDate: "2026-08-06"},
		{Amount: "1.00", CreditDebit: "credit", Currency: "EUR", ReferenceDate: "2026-02-31"},
		{Amount: "1.00", CreditDebit: "both", Currency: "EUR", ReferenceDate: "2026-08-06"},
	} {
		answers.balances["uid-1"] = bad
		result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
		if err != nil || result.BalancesSkipped != 1 {
			t.Fatalf("%+v: result = %+v, %v", bad, result, err)
		}
		if _, stored := harness.storedBalance(t, key); stored {
			t.Fatalf("%+v was stored", bad)
		}
		harness.now = harness.now.Add(7 * time.Hour)
	}
}

func TestGoCardlessBalanceFailuresAreSkipOnlyToo(t *testing.T) {
	t.Parallel()
	harness, stub := newGoCardlessFetchTest(t, nil)
	answers := newBalanceAnswers()
	harness.service.gocardless = balanceStubGC{stub, answers}
	harness.balancesOn(t, true)
	key := harness.addAccount(t, "gc-1", false)
	stub.response["gc-1"] = gcBody([]string{gcBooked("REF-1", "2026-08-06", "-12.34")}, 0)
	for name, failure := range map[string]error{
		"scope missing": banking.ErrBalanceUnavailable,
		"rate limited":  gocardless.ErrRateLimited,
		"usage limit":   gocardless.ErrUsageLimit,
		"consent":       gocardless.ErrConsentExpired,
	} {
		answers.errs["gc-1"] = failure
		result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
		if err != nil || result.FailureClass != "" || result.BalancesSkipped != 1 {
			t.Fatalf("%s: result = %+v, %v", name, result, err)
		}
		if rows := harness.storedRows(t, key); len(rows) != 1 {
			t.Fatalf("%s: rows = %+v", name, rows)
		}
		if status := harness.connectionStatus(t); status.lastClass.String != "ok" && status.lastClass.String != "" {
			t.Fatalf("%s: connection class = %q", name, status.lastClass.String)
		}
		harness.now = harness.now.Add(7 * time.Hour)
	}
	delete(answers.errs, "gc-1")
	answers.balances["gc-1"] = balanceOf("250.00", "credit", "2026-08-06")
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	if got, stored := harness.storedBalance(t, key); !stored || got.Amount != "250.00" {
		t.Fatalf("stored = %+v, %v", got, stored)
	}
}
