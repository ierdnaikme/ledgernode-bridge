package fetch

import (
	"context"
	"errors"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
)

var errMarker = errors.New("a marker")

// guardedTest is a fetch harness whose guards refuse from a chosen call on (0: never).
func guardedTest(t *testing.T, refuseContactAt, refuseCommitAt int) (*fetchTest, *int, *int) {
	t.Helper()
	harness := newFetchTest(t)
	contacts, commits := 0, 0
	harness.service.beforeContact = func(context.Context) error {
		contacts++
		if refuseContactAt > 0 && contacts >= refuseContactAt {
			return errMarker
		}
		return nil
	}
	harness.service.beforeCommit = func(context.Context) error {
		commits++
		if refuseCommitAt > 0 && commits >= refuseCommitAt {
			return errMarker
		}
		return nil
	}
	harness.addAccount(t, "uid-1", false)
	harness.addAccount(t, "uid-2", false)
	harness.source.transactions["uid-1"] = []eb.Transaction{bookedTransaction("REF-1", "1.00")}
	harness.source.transactions["uid-2"] = []eb.Transaction{bookedTransaction("REF-2", "2.00")}
	return harness, &contacts, &commits
}

func storedCount(t *testing.T, harness *fetchTest) int {
	t.Helper()
	var n int
	if err := harness.database.QueryRowContext(context.Background(), "SELECT count(*) FROM transactions").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestGuardsRunBeforeEachContactAndCommit(t *testing.T) {
	t.Parallel()
	// Control: guards that never refuse see the first contact, one contact and one commit per
	// account, and change nothing.
	harness, contacts, commits := guardedTest(t, 0, 0)
	outcome, err := harness.service.PhoneFetch(context.Background(), testNow.Add(PhoneFetchBudget))
	if err != nil || outcome.Stopped || outcome.Completed != 1 {
		t.Fatalf("outcome = %+v, %v", outcome, err)
	}
	if *contacts != 3 || *commits != 2 || storedCount(t, harness) != 2 {
		t.Fatalf("contacts %d, commits %d, rows %d", *contacts, *commits, storedCount(t, harness))
	}
	if calls := len(harness.source.callsFor("uid-1")) + len(harness.source.callsFor("uid-2")); calls != 2 {
		t.Fatalf("%d bank calls", calls)
	}
}

func TestContactGuardStopsBeforeTheNextContact(t *testing.T) {
	t.Parallel()
	// The guard refuses the third contact: the first account's rows are stored, the second account
	// is never asked.
	harness, _, _ := guardedTest(t, 3, 0)
	outcome, err := harness.service.PhoneFetch(context.Background(), testNow.Add(PhoneFetchBudget))
	if err != nil || !outcome.Stopped || !outcome.Incomplete {
		t.Fatalf("outcome = %+v, %v", outcome, err)
	}
	asked := len(harness.source.callsFor("uid-1")) + len(harness.source.callsFor("uid-2"))
	if asked != 1 || storedCount(t, harness) != 1 {
		t.Fatalf("asked %d accounts, stored %d rows", asked, storedCount(t, harness))
	}

	// Refused before the first contact, nothing is asked at all.
	harness, _, _ = guardedTest(t, 1, 0)
	if outcome, err := harness.service.PhoneFetch(context.Background(), testNow.Add(PhoneFetchBudget)); err != nil || !outcome.Stopped {
		t.Fatalf("outcome = %+v, %v", outcome, err)
	}
	if asked := len(harness.source.calls); asked != 0 {
		t.Fatalf("asked the bank %d times", asked)
	}
}

func TestCommitGuardStopsBeforeTheRowsAreStored(t *testing.T) {
	t.Parallel()
	harness, _, _ := guardedTest(t, 0, 1)
	outcome, err := harness.service.PhoneFetch(context.Background(), testNow.Add(PhoneFetchBudget))
	if err != nil || !outcome.Stopped {
		t.Fatalf("outcome = %+v, %v", outcome, err)
	}
	if n := storedCount(t, harness); n != 0 {
		t.Fatalf("%d rows committed after the guard refused", n)
	}
	if asked := len(harness.source.calls); asked != 1 {
		t.Fatalf("the bank was asked %d times after the guard refused", asked)
	}
}
