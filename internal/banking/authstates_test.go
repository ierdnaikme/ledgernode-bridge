package banking

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestStateRoundTripCarriesEveryColumn(t *testing.T) {
	database := openPersistDatabase(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0).UTC()
	digest := [32]byte{1}
	connection := [16]byte{9}
	persistInTransaction(t, database, ConnectionWrite{
		Provider: "gocardless", SessionID: "old", BankName: "Bank", Country: "LU",
		ValidUntil: now.Add(time.Hour),
	}, nil, now, func() ([16]byte, error) { return connection, nil })
	days := 90
	write := StateWrite{
		Provider: "gocardless", Digest: digest, BankName: "Bank", Country: "LU",
		InstitutionID: "BANK_LU", MaxHistoricalDays: &days, Connection: &connection,
		ValidUntil: now.Add(time.Hour),
	}
	if err := StoreState(ctx, database, write, now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	// The granted values replace the requested ones the state was stored with.
	if err := SetRequisition(ctx, database, digest, "req-1", 60, now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	claimed, err := ClaimState(ctx, database, "gocardless", digest, now)
	if err != nil {
		t.Fatal(err)
	}
	if claimed.BankName != "Bank" || claimed.Country != "LU" || claimed.InstitutionID != "BANK_LU" ||
		claimed.RequisitionID != "req-1" || claimed.MaxHistoricalDays == nil || *claimed.MaxHistoricalDays != 60 ||
		claimed.Connection == nil || *claimed.Connection != connection ||
		!claimed.ValidUntil.Equal(now.Add(2*time.Hour)) || claimed.Digest != digest {
		t.Fatalf("claimed = %+v", claimed)
	}
	if _, err := ClaimState(ctx, database, "gocardless", digest, now); !errors.Is(err, ErrStateNotClaimable) {
		t.Fatalf("second claim = %v", err)
	}
	transaction, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = transaction.Rollback() }()
	if err := CompleteState(ctx, transaction, digest, now); err != nil {
		t.Fatal(err)
	}
}

func TestClaimStateIsProviderScoped(t *testing.T) {
	database := openPersistDatabase(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0).UTC()
	for provider, digest := range map[string][32]byte{"enable_banking": {1}, "gocardless": {2}} {
		write := StateWrite{Provider: provider, Digest: digest, BankName: "Bank", Country: "LU", ValidUntil: now.Add(time.Hour)}
		if err := StoreState(ctx, database, write, now, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ClaimState(ctx, database, "gocardless", [32]byte{1}, now); !errors.Is(err, ErrStateNotClaimable) {
		t.Fatalf("gocardless claimed an enable_banking state: %v", err)
	}
	if _, err := ClaimState(ctx, database, "enable_banking", [32]byte{2}, now); !errors.Is(err, ErrStateNotClaimable) {
		t.Fatalf("enable_banking claimed a gocardless state: %v", err)
	}
	if _, err := ClaimState(ctx, database, "enable_banking", [32]byte{1}, now); err != nil {
		t.Fatalf("own-provider claim: %v", err)
	}
}

func TestStoreStateSweepsExpiredAcrossProviders(t *testing.T) {
	database := openPersistDatabase(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0).UTC()
	old := StateWrite{Provider: "gocardless", Digest: [32]byte{1}, BankName: "Bank", Country: "LU", ValidUntil: now}
	if err := StoreState(ctx, database, old, now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	later := now.Add(time.Hour)
	fresh := StateWrite{Provider: "enable_banking", Digest: [32]byte{2}, BankName: "Bank", Country: "LU", ValidUntil: later}
	if err := StoreState(ctx, database, fresh, later, later.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var stage string
	if err := database.QueryRowContext(ctx,
		"SELECT failure_stage FROM auth_sessions WHERE state_sha256 = ?", old.Digest[:]).Scan(&stage); err != nil || stage != "expired" {
		t.Fatalf("stage = %q, %v", stage, err)
	}
	FailState(ctx, database, fresh.Digest, "request", later)
	if err := database.QueryRowContext(ctx,
		"SELECT failure_stage FROM auth_sessions WHERE state_sha256 = ?", fresh.Digest[:]).Scan(&stage); err != nil || stage != "request" {
		t.Fatalf("stage = %q, %v", stage, err)
	}
}

func storeStateWithRequisition(
	t *testing.T, database *sql.DB, provider string, digest byte, requisition string, now, expiresAt time.Time,
) [32]byte {
	t.Helper()
	ctx := context.Background()
	key := [32]byte{digest}
	write := StateWrite{Provider: provider, Digest: key, BankName: "Bank", Country: "LU", ValidUntil: now.Add(time.Hour)}
	if err := StoreState(ctx, database, write, now, expiresAt); err != nil {
		t.Fatal(err)
	}
	if requisition != "" {
		if err := SetRequisition(ctx, database, key, requisition, 90, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}

	return key
}

func abandonedIDs(t *testing.T, database *sql.DB, provider string, now time.Time) []string {
	t.Helper()
	abandoned, err := AbandonedRequisitions(context.Background(), database, provider, now)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(abandoned))
	for _, entry := range abandoned {
		ids = append(ids, entry.RequisitionID)
	}

	return ids
}

func TestAbandonedRequisitionsListsOnlyUnadoptedFailedAndExpiredStates(t *testing.T) {
	t.Parallel()
	database := openPersistDatabase(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0).UTC()
	later := now.Add(2 * time.Minute)
	persistInTransaction(t, database, ConnectionWrite{
		Provider: "gocardless", SessionID: "req-live", BankName: "Bank", Country: "LU",
	}, nil, now, counter())

	failed := storeStateWithRequisition(t, database, "gocardless", 1, "req-failed", now, now.Add(time.Hour))
	FailState(ctx, database, failed, "request", now)
	expired := storeStateWithRequisition(t, database, "gocardless", 2, "req-expired", now, now.Add(time.Minute))
	storeStateWithRequisition(t, database, "gocardless", 3, "req-pending", now, now.Add(time.Hour))
	completed := storeStateWithRequisition(t, database, "gocardless", 4, "req-completed", now, now.Add(time.Hour))
	transaction, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := CompleteState(ctx, transaction, completed, now); err != nil {
		t.Fatal(err)
	}
	if err := transaction.Commit(); err != nil {
		t.Fatal(err)
	}
	other := storeStateWithRequisition(t, database, "enable_banking", 5, "req-other", now, now.Add(time.Hour))
	FailState(ctx, database, other, "request", now)
	adopted := storeStateWithRequisition(t, database, "gocardless", 6, "req-live", now, now.Add(time.Hour))
	FailState(ctx, database, adopted, "callback", now)
	bare := storeStateWithRequisition(t, database, "gocardless", 7, "", now, now.Add(time.Hour))
	FailState(ctx, database, bare, "request", now)

	got := abandonedIDs(t, database, "gocardless", later)
	if len(got) != 2 || got[0] != "req-failed" || got[1] != "req-expired" {
		t.Fatalf("abandoned = %v", got)
	}
	var stage string
	if err := database.QueryRowContext(
		context.Background(), "SELECT failure_stage FROM auth_sessions WHERE state_sha256 = ?", expired[:],
	).Scan(&stage); err != nil || stage != "expired" {
		t.Fatalf("stage = %q, err = %v", stage, err)
	}

	if err := ClearRequisition(ctx, database, failed); err != nil {
		t.Fatal(err)
	}
	if got := abandonedIDs(t, database, "gocardless", later); len(got) != 1 || got[0] != "req-expired" {
		t.Fatalf("after clearing = %v", got)
	}
}

func TestAbandonedRequisitionsAreCappedPerSweep(t *testing.T) {
	t.Parallel()
	database := openPersistDatabase(t)
	now := time.Unix(1_700_000_000, 0).UTC()
	for index := range abandonedBatch + 8 {
		key := storeStateWithRequisition(t, database, "gocardless", byte(index+1), "req-"+string(rune('A'+index)), now, now.Add(time.Hour))
		FailState(context.Background(), database, key, "request", now)
	}
	if got := abandonedIDs(t, database, "gocardless", now); len(got) != abandonedBatch {
		t.Fatalf("listed %d, want %d", len(got), abandonedBatch)
	}
}
