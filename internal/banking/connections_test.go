package banking

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestConnectionsReportProviderAndInstitution(t *testing.T) {
	t.Parallel()
	database := openPersistDatabase(t)
	newID := counter()
	now := time.Unix(1_000_000, 0)
	days := 90
	account := []Account{{UID: "acct-1", Name: "Main", Currency: "EUR", PrimaryAlias: "alias-a", Aliases: []string{"alias-a"}}}
	persistInTransaction(t, database, ConnectionWrite{
		Provider: "enable_banking", SessionID: "session-1", BankName: "Alpha", Country: "FI",
		ValidUntil: now.Add(time.Hour),
	}, account, now, newID)
	persistInTransaction(t, database, ConnectionWrite{
		Provider: "gocardless", SessionID: "req-1", BankName: "Beta", Country: "LU",
		InstitutionID: "BETA_LU", MaxHistoricalDays: &days, ValidUntil: now.Add(-time.Hour),
	}, account[:0], now.Add(time.Minute), newID)

	reader := NewLifecycle(database, func() time.Time { return now })
	connections, err := reader.Connections(context.Background())
	if err != nil || len(connections) != 2 {
		t.Fatalf("connections = %+v, err = %v", connections, err)
	}
	// Newest first: the GoCardless connection was created a minute later.
	beta, alpha := connections[0], connections[1]
	if beta.Provider != "gocardless" || beta.InstitutionID != "BETA_LU" || beta.Accounts != 0 {
		t.Fatalf("gocardless connection = %+v", beta)
	}
	if alpha.Provider != "enable_banking" || alpha.InstitutionID != "" || alpha.Accounts != 1 {
		t.Fatalf("enable banking connection = %+v", alpha)
	}
	if !reader.ConsentExpired(beta) || reader.ConsentExpired(alpha) {
		t.Fatal("consent expiry was not derived from the stored window")
	}
}

func TestConnectionsSplitReviewNoLongerSharedAndRetired(t *testing.T) {
	t.Parallel()
	database := openPersistDatabase(t)
	newID := counter()
	now := time.Unix(1_000_000, 0)
	id, _, _ := persistInTransaction(t, database, ConnectionWrite{
		Provider: "gocardless", SessionID: "req-1", BankName: "Bank", Country: "LU",
	}, twoAccounts("req1"), now, newID)
	// The renewal leaves B out.
	persistInTransaction(t, database, ConnectionWrite{
		Provider: "gocardless", Renewal: &id, SessionID: "req-2", BankName: "Bank", Country: "LU",
	}, twoAccounts("req2")[:1], now.Add(time.Minute), newID)

	lifecycle := NewLifecycle(database, func() time.Time { return now.Add(2 * time.Minute) })
	connections, err := lifecycle.Connections(context.Background())
	if err != nil || len(connections) != 1 {
		t.Fatalf("connections = %+v, err = %v", connections, err)
	}
	if got := connections[0]; got.Accounts != 2 || got.NeedsReview != 0 || got.NoLongerShared != 1 {
		t.Fatalf("before retiring = %+v", got)
	}

	retired, err := lifecycle.RetireAbsentAccounts(context.Background(), connections[0].ID)
	if err != nil || retired != 1 {
		t.Fatalf("retired = %d, err = %v", retired, err)
	}
	connections, err = lifecycle.Connections(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := connections[0]; got.Accounts != 1 || got.NeedsReview != 0 || got.NoLongerShared != 0 {
		t.Fatalf("after retiring = %+v", got)
	}
	stored := storedAccounts(t, database, id)
	if !stored["iban-b"].absent || !stored["iban-b"].retired || stored["iban-a"].retired {
		t.Fatalf("stored = %+v", stored)
	}
	// Retiring again has nothing left to retire.
	if retired, err := lifecycle.RetireAbsentAccounts(context.Background(), connections[0].ID); err != nil || retired != 0 {
		t.Fatalf("second retire = %d, err = %v", retired, err)
	}
}

func TestRetireAbsentAccountsRefusesAnUnknownConnection(t *testing.T) {
	t.Parallel()
	lifecycle := NewLifecycle(openPersistDatabase(t), nil)
	for _, connectionID := range []string{"not-a-uuid", "00000000-0000-4000-8000-000000000000"} {
		if _, err := lifecycle.RetireAbsentAccounts(context.Background(), connectionID); !errors.Is(err, ErrConnectionNotFound) {
			t.Fatalf("%s: err = %v", connectionID, err)
		}
	}
}
