package fetch

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// requireFetchableConnection checks that the connection can be fetched and returns the provider
// session it holds right now. Accounts the latest renewal no longer shares do not count: a
// connection with nothing else left has no accounts to fetch. The caller keeps that session for the whole attempt: it is what the
// account UIDs read afterwards belong to.
func (s *Service) requireFetchableConnection(ctx context.Context, connectionID [16]byte) (string, error) {
	var accounts int
	var disconnectedAt sql.NullInt64
	var session string
	err := s.database.QueryRowContext(ctx, `
		SELECT COUNT(a.source_account_key), c.disconnected_at, c.eb_session_id
		FROM bank_connections c
		LEFT JOIN bank_accounts a ON a.connection_id = c.id AND a.absent_since IS NULL
		WHERE c.id = ?
		GROUP BY c.id
	`, connectionID[:]).Scan(&accounts, &disconnectedAt, &session)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrConnectionNotFound
	}
	if err != nil {
		return "", fmt.Errorf("read bank connection: %w", err)
	}
	if disconnectedAt.Valid {
		return "", ErrConnectionDisconnected
	}
	if accounts == 0 {
		return "", ErrNoAccounts
	}

	return session, nil
}

// withinRateCap counts only attempts that durably marked a provider contact. An attempt cancelled
// before its first outbound request never reached the bank, so it must not consume a slot; once
// dispatch begins, a timeout or failure still consumes one.
func (s *Service) withinRateCap(ctx context.Context, connectionID [16]byte, now time.Time) (bool, error) {
	var attempts int
	if err := s.database.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM fetch_attempts
		WHERE connection_id = ? AND provider_contacted_at IS NOT NULL AND provider_contacted_at > ?
	`, connectionID[:], now.Add(-24*time.Hour).Unix()).Scan(&attempts); err != nil {
		return false, fmt.Errorf("count fetch attempts: %w", err)
	}

	return attempts < MaximumAttemptsPerDay, nil
}

// markProviderContact records the durable marker immediately before the first outbound provider
// request of one attempt. It is idempotent: later accounts in the same attempt keep the first mark.
func (s *Service) markProviderContact(ctx context.Context, attemptID int64, now time.Time) error {
	if _, err := s.database.ExecContext(ctx, `
		UPDATE fetch_attempts SET provider_contacted_at = ?
		WHERE id = ? AND provider_contacted_at IS NULL
	`, now.UTC().Unix(), attemptID); err != nil {
		return fmt.Errorf("mark provider contact: %w", err)
	}

	return nil
}

func (s *Service) startAttempt(
	ctx context.Context,
	connectionID [16]byte,
	trigger string,
	now time.Time,
) (int64, error) {
	// The attempt row is inserted as an intent, with no provider-contact marker: nothing has been
	// sent to the bank yet.
	result, err := s.database.ExecContext(ctx, `
		INSERT INTO fetch_attempts(connection_id, trigger_kind, started_at, outcome)
		VALUES (?, ?, ?, 'running')
	`, connectionID[:], trigger, now.Unix())
	if err != nil {
		return 0, fmt.Errorf("record fetch attempt: %w", err)
	}
	attemptID, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("identify fetch attempt: %w", err)
	}

	return attemptID, nil
}

func (s *Service) finishAttempt(
	ctx context.Context,
	attemptID int64,
	connectionID [16]byte,
	session string,
	result Result,
	failureClass string,
	schedule Schedule,
) (Result, error) {
	now := s.now().UTC()
	outcome := "ok"
	var class any
	if failureClass != "" {
		outcome = "failed"
		class = failureClass
		result.FailureClass = failureClass
	}
	next, err := s.jitteredNext(now, retryInterval(schedule.Interval, failureClass))
	if err != nil {
		return result, err
	}
	// The attempt must be recorded even when the fetch context ended (a timeout or a cancelled
	// request); otherwise the row stays 'running' and the dashboard keeps the previous status.
	bookkeeping, cancel := context.WithTimeout(context.WithoutCancel(ctx), attemptBookkeepingTimeout)
	defer cancel()
	transaction, err := s.database.BeginTx(bookkeeping, nil)
	if err != nil {
		return result, fmt.Errorf("begin fetch completion: %w", err)
	}
	defer func() { _ = transaction.Rollback() }()
	if _, err := transaction.ExecContext(bookkeeping, `
		UPDATE fetch_attempts
		SET finished_at = ?, outcome = ?, failure_class = ?, accounts = ?, inserted = ?,
		    changed = ?, unusable = ?, pending_skipped = ?, out_of_window = ?,
		    ambiguous_references = ?, superseded_versions = ?, vanished_rows = ?,
		    vanish_guard_trips = ?, replaced_versions = ?
		WHERE id = ?
	`, now.Unix(), outcome, class, result.Accounts, result.Inserted, result.Changed,
		result.Unusable, result.PendingSkipped, result.OutOfWindow,
		result.AmbiguousReferences, result.SupersededVersions, result.VanishedRows,
		result.VanishGuardTrips, result.ReplacedVersions, attemptID); err != nil {
		return result, fmt.Errorf("complete fetch attempt: %w", err)
	}
	// The attempt row above is audit data and always records what happened. The connection's status
	// is only written while it still holds the session the attempt started with: a renewal swaps the
	// provider authorization under a running fetch, so the remaining accounts fail against the old
	// one, and that failure must not overwrite the status the renewal gave the new session. The
	// renewal also cleared the schedule, so the connection is due again with fresh account UIDs.
	if _, err := transaction.ExecContext(bookkeeping, `
		UPDATE bank_connections
		SET last_fetch_at = ?, last_fetch_class = ?, last_fetch_unusable = ?,
		    last_fetch_out_of_window = ?, last_fetch_ambiguous = ?,
		    last_fetch_superseded = ?, last_fetch_vanished = ?, last_fetch_vanish_guard = ?,
		    last_fetch_replaced = ?, next_fetch_at = ?
		WHERE id = ? AND disconnected_at IS NULL AND eb_session_id = ?
	`, now.Unix(), fetchClass(failureClass), result.Unusable, result.OutOfWindow,
		result.AmbiguousReferences, result.SupersededVersions, result.VanishedRows,
		result.VanishGuardTrips, result.ReplacedVersions, next.Unix(), connectionID[:], session); err != nil {
		return result, fmt.Errorf("record fetch status: %w", err)
	}
	if err := transaction.Commit(); err != nil {
		return result, fmt.Errorf("commit fetch completion: %w", err)
	}

	return result, nil
}

// CloseInterruptedAttempts marks attempts left 'running' by a previous process as failed. It leaves
// provider_contacted_at untouched, so the daily cap still counts a request that may have reached the
// provider.
func (s *Service) CloseInterruptedAttempts(ctx context.Context) (int, error) {
	result, err := s.database.ExecContext(ctx, `
		UPDATE fetch_attempts
		SET outcome = 'failed', failure_class = 'internal', finished_at = MAX(started_at, ?)
		WHERE outcome = 'running'
	`, s.now().UTC().Unix())
	if err != nil {
		return 0, fmt.Errorf("close interrupted fetch attempts: %w", err)
	}
	closed, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count interrupted fetch attempts: %w", err)
	}

	return int(closed), nil
}

func fetchClass(failureClass string) string {
	if failureClass == "" {
		return "ok"
	}

	return failureClass
}

// retryInterval shortens the wait after a transient failure, but never below the unattended-access
// floor that also caps recorded attempts.
func retryInterval(interval time.Duration, failureClass string) time.Duration {
	switch failureClass {
	case "network", "bank_unavailable", "rate_limited":
		if interval > MinimumInterval {
			return MinimumInterval
		}
	}

	return interval
}

// LastAttempt reports the most recent attempt for one connection, used by tests and the dashboard.
func (s *Service) lastAttempt(ctx context.Context, connectionID [16]byte) (string, sql.NullString, error) {
	var outcome string
	var class sql.NullString
	err := s.database.QueryRowContext(ctx, `
		SELECT outcome, failure_class FROM fetch_attempts
		WHERE connection_id = ? ORDER BY started_at DESC, id DESC LIMIT 1
	`, connectionID[:]).Scan(&outcome, &class)

	return outcome, class, err
}
