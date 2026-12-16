package banking

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ErrStateNotClaimable is returned when a callback state is unknown, already used, expired, or
// belongs to another provider. Callers map it to their own invalid-authorization error.
var ErrStateNotClaimable = errors.New("authorization state is not claimable")

// StateWrite is one pending authorization state. Only the SHA-256 digest of the one-use state
// value is stored. InstitutionID and MaxHistoricalDays are empty and nil for Enable Banking.
type StateWrite struct {
	Provider          string
	Digest            [32]byte
	BankName          string
	Country           string
	InstitutionID     string
	MaxHistoricalDays *int
	Connection        *[16]byte
	ValidUntil        time.Time
}

// ClaimedState is a burned state with every column the completion needs. RequisitionID is empty
// until the provider request recorded one.
type ClaimedState struct {
	Digest            [32]byte
	Provider          string
	BankName          string
	Country           string
	InstitutionID     string
	MaxHistoricalDays *int
	RequisitionID     string
	Connection        *[16]byte
	ValidUntil        time.Time
}

// abandonedBatch caps one sweep so a backlog of abandoned authorizations cannot make a single
// sweep unbounded.
const abandonedBatch = 32

// AbandonedRequisition is a provider authorization handle that no connection owns: its state failed
// or expired before a completion adopted it, so the consent may still be live at the provider.
type AbandonedRequisition struct {
	Digest        [32]byte
	RequisitionID string
}

// expireStaleStates marks every stale pending state failed at the "expired" stage, whatever its
// provider.
func expireStaleStates(ctx context.Context, database *sql.DB, now time.Time) error {
	if _, err := database.ExecContext(ctx,
		"UPDATE auth_sessions SET status = 'failed', failure_stage = 'expired', completed_at = ? "+
			"WHERE status = 'pending' AND expires_at <= ?",
		now.Unix(), now.Unix(),
	); err != nil {
		return fmt.Errorf("expire authorization states: %w", err)
	}

	return nil
}

// StoreState expires every stale pending state, whatever its provider, then records a new one.
func StoreState(ctx context.Context, database *sql.DB, write StateWrite, now, expiresAt time.Time) error {
	if err := expireStaleStates(ctx, database, now); err != nil {
		return err
	}
	var connectionValue any
	if write.Connection != nil {
		connectionValue = write.Connection[:]
	}
	var institution any
	if write.InstitutionID != "" {
		institution = write.InstitutionID
	}
	var historicalDays any
	if write.MaxHistoricalDays != nil {
		historicalDays = *write.MaxHistoricalDays
	}
	if _, err := database.ExecContext(ctx, `
		INSERT INTO auth_sessions(
			state_sha256, aspsp_name, aspsp_country, connection_id, requested_valid_until,
			status, created_at, expires_at, provider, institution_id, max_historical_days
		) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?)
	`, write.Digest[:], write.BankName, write.Country, connectionValue, write.ValidUntil.Unix(),
		now.Unix(), expiresAt.Unix(), write.Provider, institution, historicalDays); err != nil {
		return fmt.Errorf("store authorization state: %w", err)
	}

	return nil
}

// FailState burns a pending state at the named stage. "The request failed", "the callback
// failed", and "it expired unused" are three different operational stories, so the stage is kept.
func FailState(ctx context.Context, database *sql.DB, digest [32]byte, stage string, now time.Time) {
	_, _ = database.ExecContext(ctx,
		"UPDATE auth_sessions SET status = 'failed', failure_stage = ?, completed_at = ? "+
			"WHERE state_sha256 = ? AND status = 'pending'",
		stage, now.Unix(), digest[:],
	)
}

// SetRequisition records the provider's authorization handle once it exists, together with the
// history window and access expiry the provider actually granted, which replace the requested
// values the state was stored with.
func SetRequisition(
	ctx context.Context,
	database *sql.DB,
	digest [32]byte,
	requisitionID string,
	maxHistoricalDays int,
	validUntil time.Time,
) error {
	if _, err := database.ExecContext(ctx, `
		UPDATE auth_sessions
		SET requisition_id = ?, max_historical_days = ?, requested_valid_until = ?
		WHERE state_sha256 = ? AND status = 'pending'
	`, requisitionID, maxHistoricalDays, validUntil.Unix(), digest[:]); err != nil {
		return fmt.Errorf("record authorization requisition: %w", err)
	}

	return nil
}

// ClaimState burns the pending, unexpired state of the given provider before any code exchange,
// so a replayed or concurrent callback cannot reuse it. A state stored for another provider is
// not claimable.
func ClaimState(ctx context.Context, database *sql.DB, provider string, digest [32]byte, now time.Time) (ClaimedState, error) {
	transaction, err := database.BeginTx(ctx, nil)
	if err != nil {
		return ClaimedState{}, fmt.Errorf("begin authorization claim: %w", err)
	}
	defer func() { _ = transaction.Rollback() }()
	claimed := ClaimedState{Digest: digest, Provider: provider}
	var connection []byte
	var institution, requisition sql.NullString
	var historicalDays sql.NullInt64
	var requestedValidUntil int64
	err = transaction.QueryRowContext(ctx, `
		SELECT aspsp_name, aspsp_country, connection_id, requested_valid_until,
			institution_id, max_historical_days, requisition_id
		FROM auth_sessions
		WHERE state_sha256 = ? AND status = 'pending' AND expires_at > ? AND provider = ?
	`, digest[:], now.Unix(), provider).Scan(
		&claimed.BankName, &claimed.Country, &connection, &requestedValidUntil,
		&institution, &historicalDays, &requisition,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return ClaimedState{}, ErrStateNotClaimable
	}
	if err != nil {
		return ClaimedState{}, fmt.Errorf("read authorization state: %w", err)
	}
	result, err := transaction.ExecContext(ctx,
		"UPDATE auth_sessions SET status = 'failed', failure_stage = 'callback', completed_at = ? "+
			"WHERE state_sha256 = ? AND status = 'pending'",
		now.Unix(), digest[:],
	)
	if err != nil {
		return ClaimedState{}, fmt.Errorf("claim authorization state: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return ClaimedState{}, ErrStateNotClaimable
	}
	if err := transaction.Commit(); err != nil {
		return ClaimedState{}, fmt.Errorf("commit authorization claim: %w", err)
	}
	claimed.ValidUntil = time.Unix(requestedValidUntil, 0).UTC()
	claimed.InstitutionID = institution.String
	claimed.RequisitionID = requisition.String
	if historicalDays.Valid {
		days := int(historicalDays.Int64)
		claimed.MaxHistoricalDays = &days
	}
	if len(connection) == 16 {
		var identifier [16]byte
		copy(identifier[:], connection)
		claimed.Connection = &identifier
	}

	return claimed, nil
}

// CompleteState marks a claimed state completed inside the persistence transaction.
func CompleteState(ctx context.Context, transaction *sql.Tx, digest [32]byte, now time.Time) error {
	if _, err := transaction.ExecContext(ctx,
		"UPDATE auth_sessions SET status = 'completed', failure_stage = NULL, completed_at = ? "+
			"WHERE state_sha256 = ?",
		now.Unix(), digest[:],
	); err != nil {
		return fmt.Errorf("complete authorization state: %w", err)
	}

	return nil
}

// AbandonedRequisitions expires stale pending states, then lists up to one batch of the provider's
// requisitions that failed or expired without being adopted. A requisition that a bank connection
// currently uses is never listed, and completed states never are: their consent is the connection.
//
// A state a completion has claimed is also failed until that completion commits, so the caller must
// hold the lifecycle lock across this read; a completion holds it from claim to commit.
func AbandonedRequisitions(
	ctx context.Context,
	database *sql.DB,
	provider string,
	now time.Time,
) ([]AbandonedRequisition, error) {
	if err := expireStaleStates(ctx, database, now); err != nil {
		return nil, err
	}
	rows, err := database.QueryContext(ctx, `
		SELECT s.state_sha256, s.requisition_id
		FROM auth_sessions s
		WHERE s.provider = ?
		  AND s.requisition_id IS NOT NULL AND s.requisition_id <> ''
		  AND (s.status = 'failed' OR (s.status = 'pending' AND s.expires_at <= ?))
		  AND NOT EXISTS (SELECT 1 FROM bank_connections c WHERE c.eb_session_id = s.requisition_id)
		ORDER BY s.created_at, s.rowid
		LIMIT ?
	`, provider, now.Unix(), abandonedBatch)
	if err != nil {
		return nil, fmt.Errorf("read abandoned authorizations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	abandoned := make([]AbandonedRequisition, 0, 4)
	for rows.Next() {
		var digest []byte
		var entry AbandonedRequisition
		if err := rows.Scan(&digest, &entry.RequisitionID); err != nil {
			return nil, fmt.Errorf("scan abandoned authorization: %w", err)
		}
		if len(digest) != len(entry.Digest) {
			return nil, errors.New("stored authorization state is invalid")
		}
		copy(entry.Digest[:], digest)
		abandoned = append(abandoned, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate abandoned authorizations: %w", err)
	}

	return abandoned, nil
}

// ClearRequisition forgets a requisition once the provider has confirmed its deletion, so the next
// sweep does not repeat it.
func ClearRequisition(ctx context.Context, database *sql.DB, digest [32]byte) error {
	if _, err := database.ExecContext(ctx,
		"UPDATE auth_sessions SET requisition_id = NULL WHERE state_sha256 = ?", digest[:],
	); err != nil {
		return fmt.Errorf("clear authorization requisition: %w", err)
	}

	return nil
}
