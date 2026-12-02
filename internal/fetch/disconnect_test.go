package fetch

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestDisconnectedConnectionsCannotFetchOrRunOnSchedule(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	harness.addAccount(t, "uid-1", false)
	if _, err := harness.database.ExecContext(context.Background(), `
		UPDATE bank_connections SET disconnected_at = ?, revocation_confirmed = 1, next_fetch_at = NULL
		WHERE id = ?
	`, testNow.Unix(), harness.connection[:]); err != nil {
		t.Fatal(err)
	}

	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); !errors.Is(err, ErrConnectionDisconnected) {
		t.Fatalf("manual fetch error = %v", err)
	}
	outcome, err := harness.service.PhoneFetch(context.Background(), testNow.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Eligible != 0 || len(harness.source.callsFor("uid-1")) != 0 {
		t.Fatalf("phone outcome = %+v, calls = %+v", outcome, harness.source.callsFor("uid-1"))
	}
	var attempts int
	if err := harness.database.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM fetch_attempts").Scan(&attempts); err != nil {
		t.Fatal(err)
	}
	if attempts != 0 {
		t.Fatalf("fetch attempts = %d", attempts)
	}
}

func TestInFlightFetchCannotStoreAfterDisconnect(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	targets, _, err := harness.service.accountsFor(context.Background(), harness.connection)
	if err != nil || len(targets) != 1 {
		t.Fatalf("accounts = %+v, %v", targets, err)
	}
	if _, err := harness.database.ExecContext(context.Background(), `
		UPDATE bank_connections SET disconnected_at = ?, revocation_confirmed = 1
		WHERE id = ?
	`, testNow.Unix(), harness.connection[:]); err != nil {
		t.Fatal(err)
	}

	if _, err := harness.service.storeAccount(
		context.Background(), targets[0], accountRows{to: "2026-08-07"}, testNow,
	); !errors.Is(err, ErrConnectionDisconnected) {
		t.Fatalf("store error = %v", err)
	}
	var watermark any
	if err := harness.database.QueryRowContext(context.Background(),
		"SELECT fetch_watermark FROM bank_accounts WHERE source_account_key = ?", key[:],
	).Scan(&watermark); err != nil {
		t.Fatal(err)
	}
	if watermark != nil {
		t.Fatalf("watermark advanced after disconnect: %v", watermark)
	}
}
