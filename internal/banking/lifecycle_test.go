package banking

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type recordingRevoker struct {
	mutex    sync.Mutex
	sessions []string
	err      error
}

func (r *recordingRevoker) Revoke(_ context.Context, sessionID string) error {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.sessions = append(r.sessions, sessionID)

	return r.err
}

func seedMixedConnections(t *testing.T, lifecycle *Lifecycle) {
	t.Helper()
	newID := counter()
	now := time.Unix(1_000_000, 0)
	account := []Account{{UID: "acct-1", Name: "Main", Currency: "EUR", PrimaryAlias: "alias-a", Aliases: []string{"alias-a"}}}
	persistInTransaction(t, lifecycle.database, ConnectionWrite{
		Provider: "enable_banking", SessionID: "eb-session", BankName: "Alpha", Country: "FI",
		ValidUntil: now.Add(time.Hour),
	}, account, now, newID)
	persistInTransaction(t, lifecycle.database, ConnectionWrite{
		Provider: "gocardless", SessionID: "gc-requisition", BankName: "Beta", Country: "LU",
		ValidUntil: now.Add(time.Hour),
	}, account[:0], now.Add(time.Minute), newID)
	persistInTransaction(t, lifecycle.database, ConnectionWrite{
		Provider: "gocardless", SessionID: "gc-other", BankName: "Gamma", Country: "LU",
		ValidUntil: now.Add(time.Hour),
	}, account[:0], now.Add(2*time.Minute), newID)
}

func TestDisconnectAllRevokesEachProviderThroughItsOwnRevoker(t *testing.T) {
	t.Parallel()
	lifecycle := NewLifecycle(openPersistDatabase(t), func() time.Time { return time.Unix(2_000_000, 0) })
	seedMixedConnections(t, lifecycle)
	eb := &recordingRevoker{}
	gc := &recordingRevoker{err: errors.New("provider refused")}
	lifecycle.Register("enable_banking", eb)
	lifecycle.Register("gocardless", gc)

	result, err := lifecycle.DisconnectAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.Connections != 3 || result.RevocationConfirmed != 1 || result.RevocationUnconfirmed != 2 {
		t.Fatalf("result = %+v", result)
	}
	if len(eb.sessions) != 1 || eb.sessions[0] != "eb-session" || len(gc.sessions) != 2 {
		t.Fatalf("revoked eb=%v gc=%v", eb.sessions, gc.sessions)
	}
	var active, confirmed int
	if err := lifecycle.database.QueryRowContext(
		context.Background(), "SELECT COUNT(*), COALESCE(SUM(revocation_confirmed), 0) FROM bank_connections WHERE disconnected_at IS NOT NULL",
	).Scan(&active, &confirmed); err != nil || active != 3 || confirmed != 1 {
		t.Fatalf("disconnected = %d, confirmed = %d, err = %v", active, confirmed, err)
	}
}

func TestUnregisteredProviderCountsAsUnconfirmed(t *testing.T) {
	t.Parallel()
	lifecycle := NewLifecycle(openPersistDatabase(t), nil)
	seedMixedConnections(t, lifecycle)
	eb := &recordingRevoker{}
	lifecycle.Register("enable_banking", eb)

	result, err := lifecycle.DisconnectAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.RevocationConfirmed != 1 || result.RevocationUnconfirmed != 2 {
		t.Fatalf("result = %+v", result)
	}
}

func TestDisconnectOneLeavesOtherProviderUntouched(t *testing.T) {
	t.Parallel()
	lifecycle := NewLifecycle(openPersistDatabase(t), nil)
	seedMixedConnections(t, lifecycle)
	eb := &recordingRevoker{}
	gc := &recordingRevoker{}
	lifecycle.Register("enable_banking", eb)
	lifecycle.Register("gocardless", gc)
	connections, err := lifecycle.Connections(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var target string
	for _, connection := range connections {
		if connection.Provider == "gocardless" && connection.BankName == "Beta" {
			target = connection.ID
		}
	}

	if _, err := lifecycle.Disconnect(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	if len(eb.sessions) != 0 || len(gc.sessions) != 1 || gc.sessions[0] != "gc-requisition" {
		t.Fatalf("revoked eb=%v gc=%v", eb.sessions, gc.sessions)
	}
	if _, err := lifecycle.Disconnect(context.Background(), target); !errors.Is(err, ErrConnectionDisconnected) {
		t.Fatalf("repeat disconnect error = %v", err)
	}
}

type blockingRevoker struct{}

func (blockingRevoker) Revoke(ctx context.Context, _ string) error {
	<-ctx.Done()

	return ctx.Err()
}

func TestDisconnectBoundsRevocationAndStillCommitsLocally(t *testing.T) {
	t.Parallel()
	lifecycle := NewLifecycle(openPersistDatabase(t), nil)
	lifecycle.revocationBudget = 50 * time.Millisecond
	seedMixedConnections(t, lifecycle)
	lifecycle.Register("enable_banking", blockingRevoker{})
	lifecycle.Register("gocardless", blockingRevoker{})

	started := time.Now()
	result, err := lifecycle.DisconnectAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("disconnect took %s", elapsed)
	}
	if result.Connections != 3 || result.RevocationConfirmed != 0 || result.RevocationUnconfirmed != 3 {
		t.Fatalf("result = %+v", result)
	}
	var disconnected int
	if err := lifecycle.database.QueryRowContext(
		context.Background(), "SELECT COUNT(*) FROM bank_connections WHERE disconnected_at IS NOT NULL",
	).Scan(&disconnected); err != nil || disconnected != 3 {
		t.Fatalf("disconnected = %d, err = %v", disconnected, err)
	}
}
