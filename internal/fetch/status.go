package fetch

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
)

// ConnectionStatus is the dashboard view of one connection's fetch state: times, a coarse class,
// and counts. It carries no transaction content of any kind.
type ConnectionStatus struct {
	LastFetchAt     *time.Time
	LastClass       string
	LastUnusable    int
	LastOutOfWindow int
	LastAmbiguous   int
	LastSuperseded  int
	// LastReplaced counts provisional bank rows replaced by their final version in the last fetch;
	// LastVanished counts rows that left the feed without a replacement; LastVanishGuard counts
	// accounts whose response was too incomplete to judge.
	LastReplaced    int
	LastVanished    int
	LastVanishGuard int
	NextFetchAt     *time.Time
	Transactions    int
}

// Status returns fetch state for every connection, keyed by canonical connection UUID.
func (s *Service) Status(ctx context.Context) (map[string]ConnectionStatus, error) {
	rows, err := s.database.QueryContext(ctx, `
		SELECT c.id, c.last_fetch_at, c.last_fetch_class, c.last_fetch_unusable,
		       c.last_fetch_out_of_window, c.last_fetch_ambiguous, c.last_fetch_superseded,
		       c.last_fetch_replaced, c.last_fetch_vanished, c.last_fetch_vanish_guard,
		       c.next_fetch_at,
		       (
		           SELECT COUNT(*) FROM transactions t
		           JOIN bank_accounts a ON a.source_account_key = t.source_account_key
		           WHERE a.connection_id = c.id
		       )
		FROM bank_connections c
	`)
	if err != nil {
		return nil, fmt.Errorf("read fetch status: %w", err)
	}
	defer func() { _ = rows.Close() }()
	statuses := make(map[string]ConnectionStatus)
	for rows.Next() {
		var identifier []byte
		var lastFetchAt, nextFetchAt sql.NullInt64
		var lastClass sql.NullString
		var status ConnectionStatus
		if err := rows.Scan(
			&identifier, &lastFetchAt, &lastClass, &status.LastUnusable,
			&status.LastOutOfWindow, &status.LastAmbiguous,
			&status.LastSuperseded, &status.LastReplaced, &status.LastVanished,
			&status.LastVanishGuard, &nextFetchAt, &status.Transactions,
		); err != nil {
			return nil, fmt.Errorf("scan fetch status: %w", err)
		}
		if len(identifier) != 16 {
			return nil, errors.New("stored bank connection is invalid")
		}
		var value [16]byte
		copy(value[:], identifier)
		status.LastClass = lastClass.String
		if lastFetchAt.Valid {
			moment := time.Unix(lastFetchAt.Int64, 0).UTC()
			status.LastFetchAt = &moment
		}
		if nextFetchAt.Valid {
			moment := time.Unix(nextFetchAt.Int64, 0).UTC()
			status.NextFetchAt = &moment
		}
		statuses[envelope.FormatUUID(value)] = status
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate fetch status: %w", err)
	}

	return statuses, nil
}
