package banking

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
)

// DisconnectedSessionID is the placeholder a disconnect leaves in a connection's session column
// once its provider authorization is revoked or abandoned. It never names a real authorization, so
// nothing may be revoked or deleted under it.
const DisconnectedSessionID = "disconnected"

// ErrConnectionDisconnected is returned when a disconnect names an already inactive connection.
var ErrConnectionDisconnected = errors.New("bank connection is already disconnected")

// ErrRevocationUnconfirmed is a disconnect that kept the connection because the provider didn't
// confirm the revocation.
var ErrRevocationUnconfirmed = errors.New("the provider did not confirm the revocation")

// Revoker asks one provider to revoke a stored authorization. Some banks do not implement
// revocation, so callers continue with the local disconnect after an error.
type Revoker interface {
	Revoke(ctx context.Context, sessionID string) error
}

// DisconnectResult separates local lifecycle success from best-effort provider revocation.
// A failed provider call must never be presented as confirmed revocation.
type DisconnectResult struct {
	Connections           int
	RevocationConfirmed   int
	RevocationUnconfirmed int
}

type disconnectTarget struct {
	id        [16]byte
	provider  string
	sessionID string
}

// Lifecycle owns the connection lifecycle shared by every provider: the one mutex that serializes
// authorization start, completion, and disconnect, the disconnect algorithm, and the connection
// read model behind the dashboard.
type Lifecycle struct {
	database *sql.DB
	now      func() time.Time
	mutex    sync.Mutex
	registry sync.RWMutex
	revokers map[string]Revoker
	// revocationBudget bounds the provider revocations of one disconnect, under the server's
	// 30-second WriteTimeout.
	revocationBudget time.Duration
}

// NewLifecycle builds the lifecycle; a nil clock means time.Now.
func NewLifecycle(database *sql.DB, now func() time.Time) *Lifecycle {
	if now == nil {
		now = time.Now
	}

	return &Lifecycle{database: database, now: now, revokers: make(map[string]Revoker), revocationBudget: 20 * time.Second}
}

// Register installs the revoker for one provider. A provider without one counts every
// revocation as unconfirmed.
func (l *Lifecycle) Register(provider string, revoker Revoker) {
	l.registry.Lock()
	defer l.registry.Unlock()
	l.revokers[provider] = revoker
}

// Lock serializes authorization start, completion, and disconnect across every provider.
func (l *Lifecycle) Lock() { l.mutex.Lock() }

// Unlock releases the lock taken by Lock.
func (l *Lifecycle) Unlock() { l.mutex.Unlock() }

// Disconnect marks one connection inactive after a best-effort remote revocation. Stored source
// data is retained so reconnect can preserve durable identities and export replay.
func (l *Lifecycle) Disconnect(ctx context.Context, connectionID string) (DisconnectResult, error) {
	identifier, err := envelope.ParseUUID(connectionID)
	if err != nil {
		return DisconnectResult{}, ErrConnectionNotFound
	}
	l.Lock()
	defer l.Unlock()
	targets, err := l.disconnectTargets(ctx, &identifier)
	if err != nil {
		return DisconnectResult{}, err
	}

	return l.disconnect(ctx, targets, false, false)
}

// DisconnectConfirmed revokes one connection at its provider and disconnects it locally only once
// the provider confirmed: when it didn't, the connection stays and the error is
// ErrRevocationUnconfirmed, so the owner can try again rather than leave a consent live with nothing
// left to revoke it.
func (l *Lifecycle) DisconnectConfirmed(ctx context.Context, connectionID string) (DisconnectResult, error) {
	identifier, err := envelope.ParseUUID(connectionID)
	if err != nil {
		return DisconnectResult{}, ErrConnectionNotFound
	}
	l.Lock()
	defer l.Unlock()
	targets, err := l.disconnectTargets(ctx, &identifier)
	if err != nil {
		return DisconnectResult{}, err
	}

	return l.disconnect(ctx, targets, false, true)
}

// DisconnectAll marks all currently active connections inactive in one local transaction.
func (l *Lifecycle) DisconnectAll(ctx context.Context) (DisconnectResult, error) {
	l.Lock()
	defer l.Unlock()
	targets, err := l.disconnectTargets(ctx, nil)
	if err != nil {
		return DisconnectResult{}, err
	}

	return l.disconnect(ctx, targets, true, false)
}

func (l *Lifecycle) disconnectTargets(ctx context.Context, identifier *[16]byte) ([]disconnectTarget, error) {
	query := "SELECT id, provider, eb_session_id FROM bank_connections WHERE disconnected_at IS NULL"
	var arguments []any
	if identifier != nil {
		query += " AND id = ?"
		arguments = append(arguments, identifier[:])
	}
	query += " ORDER BY created_at"
	rows, err := l.database.QueryContext(ctx, query, arguments...)
	if err != nil {
		return nil, fmt.Errorf("read active bank connections: %w", err)
	}
	defer func() { _ = rows.Close() }()
	targets := make([]disconnectTarget, 0, 4)
	for rows.Next() {
		var raw []byte
		var target disconnectTarget
		if err := rows.Scan(&raw, &target.provider, &target.sessionID); err != nil {
			return nil, fmt.Errorf("scan active bank connection: %w", err)
		}
		if len(raw) != len(target.id) {
			return nil, errors.New("stored bank connection is invalid")
		}
		copy(target.id[:], raw)
		targets = append(targets, target)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate active bank connections: %w", err)
	}
	if identifier != nil && len(targets) == 0 {
		var disconnectedAt sql.NullInt64
		err := l.database.QueryRowContext(ctx,
			"SELECT disconnected_at FROM bank_connections WHERE id = ?", identifier[:],
		).Scan(&disconnectedAt)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return nil, ErrConnectionNotFound
		case err != nil:
			return nil, fmt.Errorf("read bank connection lifecycle: %w", err)
		case disconnectedAt.Valid:
			return nil, ErrConnectionDisconnected
		default:
			return nil, ErrConnectionNotFound
		}
	}

	return targets, nil
}

// revoke asks the target's own provider to revoke it; an unregistered provider is unconfirmed.
func (l *Lifecycle) revoke(ctx context.Context, target disconnectTarget) bool {
	l.registry.RLock()
	revoker := l.revokers[target.provider]
	l.registry.RUnlock()
	if revoker == nil {
		return false
	}

	return revoker.Revoke(ctx, target.sessionID) == nil
}

func (l *Lifecycle) disconnect(
	ctx context.Context,
	targets []disconnectTarget,
	invalidateAllAuthorizations bool,
	requireConfirmed bool,
) (DisconnectResult, error) {
	result := DisconnectResult{Connections: len(targets)}
	confirmed := make(map[[16]byte]bool, len(targets))
	type revocationOutcome struct {
		identifier [16]byte
		confirmed  bool
	}
	outcomes := make(chan revocationOutcome, len(targets))
	revocationContext, cancelRevocations := context.WithTimeout(ctx, l.revocationBudget)
	defer cancelRevocations()
	var revocations sync.WaitGroup
	revocations.Add(len(targets))
	for _, target := range targets {
		go func(item disconnectTarget) {
			defer revocations.Done()
			outcomes <- revocationOutcome{identifier: item.id, confirmed: l.revoke(revocationContext, item)}
		}(target)
	}
	revocations.Wait()
	close(outcomes)
	for outcome := range outcomes {
		if outcome.confirmed {
			confirmed[outcome.identifier] = true
			result.RevocationConfirmed++
		} else {
			result.RevocationUnconfirmed++
		}
	}
	if len(targets) == 0 && !invalidateAllAuthorizations {
		return result, nil
	}
	if requireConfirmed && result.RevocationUnconfirmed > 0 {
		return result, ErrRevocationUnconfirmed
	}
	// Once the admin confirms disconnect, a browser cancellation or exhausted provider deadline
	// must not leave local fetching enabled. Preserve request values but give the local transaction
	// its own short completion window.
	localContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	now := l.now().UTC().Unix()
	transaction, err := l.database.BeginTx(localContext, nil)
	if err != nil {
		return result, fmt.Errorf("begin bank disconnect: %w", err)
	}
	defer func() { _ = transaction.Rollback() }()
	if invalidateAllAuthorizations {
		if _, err := transaction.ExecContext(localContext, `
			UPDATE auth_sessions
			SET status = 'failed', failure_stage = 'callback', completed_at = ?
			WHERE status = 'pending'
		`, now); err != nil {
			return result, fmt.Errorf("invalidate all bank authorizations: %w", err)
		}
	}
	for _, target := range targets {
		if !invalidateAllAuthorizations {
			if _, err := transaction.ExecContext(localContext, `
			UPDATE auth_sessions
			SET status = 'failed', failure_stage = 'callback', completed_at = ?
			WHERE connection_id = ? AND status = 'pending'
		`, now, target.id[:]); err != nil {
				return result, fmt.Errorf("invalidate bank authorization: %w", err)
			}
		}
		revoked := 0
		if confirmed[target.id] {
			revoked = 1
		}
		update, err := transaction.ExecContext(localContext, `
			UPDATE bank_connections
			SET eb_session_id = ?, disconnected_at = ?, revocation_confirmed = ?,
			    next_fetch_at = NULL, updated_at = ?
			WHERE id = ? AND disconnected_at IS NULL
		`, DisconnectedSessionID, now, revoked, now, target.id[:])
		if err != nil {
			return result, fmt.Errorf("disconnect bank connection: %w", err)
		}
		if affected, affectedErr := update.RowsAffected(); affectedErr != nil || affected != 1 {
			return result, errors.New("bank connection changed during disconnect")
		}
	}
	if err := transaction.Commit(); err != nil {
		return result, fmt.Errorf("commit bank disconnect: %w", err)
	}

	return result, nil
}
