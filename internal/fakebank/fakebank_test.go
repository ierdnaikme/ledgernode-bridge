//go:build fakebank

package fakebank

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
	"github.com/ierdnaikme/ledgernode-bridge/internal/fetch"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state/statetest"
)

var anchor = time.Date(2026, time.August, 7, 9, 0, 0, 0, time.UTC)

const (
	from = "2026-01-01"
	to   = "2026-12-31"
)

// answers is every answer a scenario gives over three calls, in both shapes, as JSON.
func answers(t *testing.T, scenario Scenario, at time.Time) []string {
	t.Helper()
	ctx := context.Background()
	var out []string
	for _, shape := range []string{EnableBanking, GoCardless} {
		bank, err := New(scenario, at)
		if err != nil {
			t.Fatal(err)
		}
		for range 3 {
			var answer any
			var err error
			if shape == EnableBanking {
				answer, err = bank.EnableBanking().Transactions(ctx, AccountUID, from, to)
			} else {
				answer, err = bank.GoCardless().Transactions(ctx, AccountUID, from, to)
			}
			b, jerr := json.Marshal(answer)
			if jerr != nil {
				t.Fatal(jerr)
			}
			out = append(out, string(b)+"|"+banking.FailureClass(err))
		}
	}
	return out
}

func TestEachScenarioIsStableAcrossRuns(t *testing.T) {
	t.Parallel()
	for _, scenario := range Scenarios() {
		first, second := answers(t, scenario, anchor), answers(t, scenario, anchor)
		if !reflect.DeepEqual(first, second) {
			t.Errorf("%s: two runs answered differently", scenario)
		}
		// Control: the comparison sees a difference when there is one. Failing scenarios answer
		// no rows, so only the row scenarios move with the anchor.
		if banking.FailureClass((&Bank{scenario: scenario}).failure()) == "ok" &&
			reflect.DeepEqual(first, answers(t, scenario, anchor.AddDate(0, 0, 1))) {
			t.Errorf("%s: a different anchor answered the same rows", scenario)
		}
	}
}

func TestUnknownScenarioAndProviderAreRefused(t *testing.T) {
	t.Parallel()
	if _, err := New("no-such-scenario", anchor); err == nil {
		t.Fatal("an unknown scenario was accepted")
	}
	if _, err := New(Small, anchor); err != nil {
		t.Fatalf("a known scenario was refused: %v", err)
	}
	database := openDatabase(t)
	if _, err := Install(context.Background(), database, Small, "no-such-provider", anchor); err == nil {
		t.Fatal("an unknown provider was accepted")
	}
	if _, err := Install(context.Background(), database, Small, EnableBanking, anchor); err != nil {
		t.Fatalf("a known provider was refused: %v", err)
	}
}

func TestScenarioShapes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	rows := func(scenario Scenario) int {
		bank, err := New(scenario, anchor)
		if err != nil {
			t.Fatal(err)
		}
		got, err := bank.EnableBanking().Transactions(ctx, AccountUID, from, to)
		if err != nil {
			t.Fatal(err)
		}
		gc, err := bank.GoCardless().Transactions(ctx, AccountUID, from, to)
		if err != nil {
			t.Fatal(err)
		}
		if len(gc.Booked()) != len(got) {
			t.Fatalf("%s: %d Enable Banking rows but %d GoCardless rows", scenario, len(got), len(gc.Booked()))
		}
		return len(got)
	}
	for scenario, want := range map[Scenario]int{Small: 5, EmptyAccountName: 5, History25k: 25_000, UnreferencedEqual: 25_000} {
		if got := rows(scenario); got != want {
			t.Errorf("%s: %d rows, want %d", scenario, got, want)
		}
	}

	// The four equal rows: no reference, equal in everything, at the documented positions.
	bank, err := New(UnreferencedEqual, anchor)
	if err != nil {
		t.Fatal(err)
	}
	all, err := bank.EnableBanking().Transactions(ctx, AccountUID, from, to)
	if err != nil {
		t.Fatal(err)
	}
	var positions []int
	for i, row := range all {
		if row.EntryReference == "" {
			positions = append(positions, i)
			if !reflect.DeepEqual(row, all[500]) {
				t.Errorf("row %d differs from row 500", i)
			}
		}
	}
	if !reflect.DeepEqual(positions, []int{500, 5_000, 12_000, 22_000}) {
		t.Errorf("unreferenced rows at %v", positions)
	}

	// Failing scenarios fail every call, in both shapes, with their class.
	for scenario, want := range map[Scenario]error{
		ConsentExpired: banking.ErrConsentExpired, RateLimited: banking.ErrRateLimited, Unavailable: banking.ErrBankUnavailable,
	} {
		bank, err := New(scenario, anchor)
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if _, err := bank.EnableBanking().Transactions(ctx, AccountUID, from, to); !errors.Is(err, want) {
				t.Errorf("%s, Enable Banking: %v", scenario, err)
			}
			if _, err := bank.GoCardless().Transactions(ctx, AccountUID, from, to); !errors.Is(err, want) {
				t.Errorf("%s, GoCardless: %v", scenario, err)
			}
		}
	}

	// The window is applied: one day answers only that day's rows.
	small, err := New(Small, anchor)
	if err != nil {
		t.Fatal(err)
	}
	day := anchor.Format(time.DateOnly)
	one, err := small.EnableBanking().Transactions(ctx, AccountUID, day, day)
	if err != nil || len(one) != 1 || one[0].BookingDate != day {
		t.Fatalf("one day answered %d rows, %v", len(one), err)
	}
	if other, err := small.EnableBanking().Transactions(ctx, "FAKE-OTHER", from, to); err != nil || len(other) != 0 {
		t.Fatalf("an unknown account answered %d rows, %v", len(other), err)
	}
}

func openDatabase(t *testing.T) *sql.DB {
	t.Helper()
	database, err := statetest.Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return database
}

func TestInstallIsDeterministic(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	first, err := Install(ctx, openDatabase(t), Small, EnableBanking, anchor)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Install(ctx, openDatabase(t), Small, EnableBanking, anchor.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("two installs differ: %+v, %+v", first, second)
	}
	other, err := Install(ctx, openDatabase(t), Small, GoCardless, anchor)
	if err != nil {
		t.Fatal(err)
	}
	if other == first {
		t.Fatal("another provider got the same IDs")
	}
}

// fetchHarness runs the real fetch against a scenario in one provider shape.
type fetchHarness struct {
	database *sql.DB
	service  *fetch.Service
	install  Installation
	bank     *Bank
	now      time.Time
}

func newFetchHarness(t *testing.T, scenario Scenario, provider string) *fetchHarness {
	t.Helper()
	h := &fetchHarness{database: openDatabase(t), now: anchor}
	bank, err := New(scenario, anchor)
	if err != nil {
		t.Fatal(err)
	}
	h.bank = bank
	if h.install, err = Install(context.Background(), h.database, scenario, provider, anchor); err != nil {
		t.Fatal(err)
	}
	h.service = fetch.NewService(h.database, bank.EnableBanking(), fetch.Config{
		GoCardless: bank.GoCardless(),
		Now:        func() time.Time { return h.now },
	})
	return h
}

func (h *fetchHarness) fetch(t *testing.T) (fetch.Result, error) {
	t.Helper()
	return h.service.Fetch(context.Background(), h.install.ConnectionID, true)
}

func (h *fetchHarness) count(t *testing.T, query string) int {
	t.Helper()
	var n int
	if err := h.database.QueryRowContext(context.Background(), query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestScenariosThroughTheFetch(t *testing.T) {
	t.Parallel()
	for _, provider := range []string{EnableBanking, GoCardless} {
		for _, scenario := range []Scenario{Small, EmptyAccountName, UnreferencedEqual} {
			h := newFetchHarness(t, scenario, provider)
			result, err := h.fetch(t)
			if err != nil {
				t.Fatalf("%s %s: %v", provider, scenario, err)
			}
			want := map[Scenario]int{Small: 5, EmptyAccountName: 5, UnreferencedEqual: 25_000}[scenario]
			if result.Inserted != want || h.count(t, "SELECT count(*) FROM transactions") != want {
				t.Errorf("%s %s: inserted %d, want %d", provider, scenario, result.Inserted, want)
			}
			if h.bank.Calls(AccountUID) != 1 {
				t.Errorf("%s %s: the bank was called %d times", provider, scenario, h.bank.Calls(AccountUID))
			}
		}
	}

	h := newFetchHarness(t, EmptyAccountName, EnableBanking)
	if n := h.count(t, "SELECT count(*) FROM bank_accounts WHERE name = ''"); n != 1 {
		t.Fatalf("%d accounts without a name", n)
	}
	h = newFetchHarness(t, Small, EnableBanking)
	if n := h.count(t, "SELECT count(*) FROM bank_accounts WHERE name = ''"); n != 0 {
		t.Fatalf("control: %d accounts without a name", n)
	}

	// The four equal rows are four rows.
	h = newFetchHarness(t, UnreferencedEqual, EnableBanking)
	if _, err := h.fetch(t); err != nil {
		t.Fatal(err)
	}
	if n := h.count(t, "SELECT count(*) FROM transactions WHERE entry_reference IS NULL"); n != 4 {
		t.Fatalf("%d unreferenced rows stored, want 4", n)
	}
}

func TestFailingScenariosThroughTheFetch(t *testing.T) {
	t.Parallel()
	for _, provider := range []string{EnableBanking, GoCardless} {
		for scenario, want := range map[Scenario]string{
			ConsentExpired: "consent_expired", RateLimited: "rate_limited", Unavailable: "bank_unavailable",
		} {
			h := newFetchHarness(t, scenario, provider)
			result, err := h.fetch(t)
			if got := banking.FailureClass(err); got != want && result.FailureClass != want {
				t.Errorf("%s %s: class %q (result %q), want %q", provider, scenario, got, result.FailureClass, want)
			}
			if n := h.count(t, "SELECT count(*) FROM transactions"); n != 0 {
				t.Errorf("%s %s: %d rows stored", provider, scenario, n)
			}
		}
	}
}

func TestProvisionalRowIsReplaced(t *testing.T) {
	t.Parallel()
	h := newFetchHarness(t, ProvisionalReplaced, EnableBanking)
	first, err := h.fetch(t)
	if err != nil || first.Inserted != 2 {
		t.Fatalf("first fetch: %+v, %v", first, err)
	}
	h.now = h.now.AddDate(0, 0, 1)
	second, err := h.fetch(t)
	if err != nil || second.ReplacedVersions != 1 || second.Inserted != 0 {
		t.Fatalf("second fetch: %+v, %v", second, err)
	}
	if n := h.count(t, "SELECT count(*) FROM transactions WHERE entry_reference = 'FAKE-REF-FINAL' AND supersedes_digest IS NOT NULL"); n != 1 {
		t.Fatalf("the final row does not supersede the provisional one (%d)", n)
	}

	// GoCardless: the pending row is counted, then the booked row arrives.
	g := newFetchHarness(t, ProvisionalReplaced, GoCardless)
	first, err = g.fetch(t)
	if err != nil || first.Inserted != 1 || first.PendingSkipped != 1 {
		t.Fatalf("GoCardless first fetch: %+v, %v", first, err)
	}
	g.now = g.now.AddDate(0, 0, 1)
	second, err = g.fetch(t)
	if err != nil || second.Inserted != 1 || second.PendingSkipped != 0 {
		t.Fatalf("GoCardless second fetch: %+v, %v", second, err)
	}
}
