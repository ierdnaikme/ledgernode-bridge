package banking

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
)

// Connection is the dashboard view of one bank authorization. It deliberately carries counts and
// consent expiry only: no account name, IBAN, balance, or transaction ever reaches a browser.
type Connection struct {
	ID                  string
	Provider            string
	BankName            string
	Country             string
	InstitutionID       string
	ValidUntil          *time.Time
	CreatedAt           time.Time
	UpdatedAt           time.Time
	DisconnectedAt      *time.Time
	RevocationConfirmed bool
	// Accounts counts the accounts the administrator has not retired. NeedsReview and NoLongerShared
	// split off the ones that are not fetched: an ambiguous match, and an account the latest renewal
	// left out.
	Accounts       int
	NeedsReview    int
	NoLongerShared int
	// LastFetchClass is the class of the last fetch (FailureClass), "" before the first.
	LastFetchClass string
	LastFetchAt    *time.Time
}

// Connections lists every connection, newest first, disconnected ones included.
func (l *Lifecycle) Connections(ctx context.Context) ([]Connection, error) {
	rows, err := l.database.QueryContext(ctx, `
		SELECT c.id, c.provider, c.aspsp_name, c.aspsp_country, c.institution_id, c.valid_until, c.created_at, c.updated_at,
		       c.disconnected_at, c.revocation_confirmed, c.last_fetch_class, c.last_fetch_at,
		       COUNT(a.source_account_key) - COUNT(a.retired_at),
		       COALESCE(SUM(a.needs_review = 1 AND a.absent_since IS NULL), 0),
		       COUNT(a.absent_since) - COUNT(a.retired_at)
		FROM bank_connections c
		LEFT JOIN bank_accounts a ON a.connection_id = c.id
		GROUP BY c.id
		ORDER BY c.created_at DESC
	`)
	if err != nil {
		return nil, fmt.Errorf("list bank connections: %w", err)
	}
	defer func() { _ = rows.Close() }()
	connections := make([]Connection, 0, 4)
	for rows.Next() {
		var identifier []byte
		var validUntil sql.NullInt64
		var disconnectedAt sql.NullInt64
		var institution, lastClass sql.NullString
		var lastAt sql.NullInt64
		var createdAt, updatedAt int64
		var connection Connection
		if err := rows.Scan(
			&identifier, &connection.Provider, &connection.BankName, &connection.Country,
			&institution, &validUntil,
			&createdAt, &updatedAt, &disconnectedAt, &connection.RevocationConfirmed, &lastClass, &lastAt,
			&connection.Accounts, &connection.NeedsReview, &connection.NoLongerShared,
		); err != nil {
			return nil, fmt.Errorf("scan bank connection: %w", err)
		}
		if len(identifier) != 16 {
			return nil, fmt.Errorf("stored bank connection is invalid")
		}
		var value [16]byte
		copy(value[:], identifier)
		connection.ID = envelope.FormatUUID(value)
		connection.InstitutionID = institution.String
		connection.LastFetchClass = lastClass.String
		if lastAt.Valid {
			at := time.Unix(lastAt.Int64, 0).UTC()
			connection.LastFetchAt = &at
		}
		connection.CreatedAt = time.Unix(createdAt, 0).UTC()
		connection.UpdatedAt = time.Unix(updatedAt, 0).UTC()
		if validUntil.Valid {
			expiry := time.Unix(validUntil.Int64, 0).UTC()
			connection.ValidUntil = &expiry
		}
		if disconnectedAt.Valid {
			disconnected := time.Unix(disconnectedAt.Int64, 0).UTC()
			connection.DisconnectedAt = &disconnected
		}
		connections = append(connections, connection)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate bank connections: %w", err)
	}

	return connections, nil
}

// StoredAccount is one account of a connection as the banks page names it: its name and masked
// identifier, never a full number.
type StoredAccount struct {
	Label          string // DisplayName of the name, the masked identifier and the currency
	NeedsReview    bool
	NoLongerShared bool
}

// Accounts lists a connection's accounts that are not retired, in the order they were stored.
func (l *Lifecycle) Accounts(ctx context.Context, connectionID string) ([]StoredAccount, error) {
	identifier, err := envelope.ParseUUID(connectionID)
	if err != nil {
		return nil, ErrConnectionNotFound
	}
	rows, err := l.database.QueryContext(ctx, `
		SELECT name, iban_masked, currency, needs_review, absent_since IS NOT NULL FROM bank_accounts
		WHERE connection_id = ? AND retired_at IS NULL ORDER BY created_at, source_account_key
	`, identifier[:])
	if err != nil {
		return nil, fmt.Errorf("list bank accounts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []StoredAccount
	for rows.Next() {
		var name, masked, currency string
		var a StoredAccount
		if err := rows.Scan(&name, &masked, &currency, &a.NeedsReview, &a.NoLongerShared); err != nil {
			return nil, fmt.Errorf("scan bank account: %w", err)
		}
		a.Label = DisplayName(name, masked, currency)
		out = append(out, a)
	}
	return out, rows.Err()
}

// ConsentExpired reports whether the stored consent window has passed.
func (l *Lifecycle) ConsentExpired(connection Connection) bool {
	if connection.DisconnectedAt != nil {
		return false
	}
	if connection.ValidUntil == nil {
		return false
	}

	return !connection.ValidUntil.After(l.now().UTC())
}

// RetireAbsentAccounts records that the administrator accepts every account of one connection that
// the latest renewal no longer shares. Retired accounts drop out of the dashboard's counts and stay
// unfetched; their source keys and stored transactions are kept, and a later renewal that shares an
// account again restores it. The lifecycle lock keeps it from interleaving with a renewal.
func (l *Lifecycle) RetireAbsentAccounts(ctx context.Context, connectionID string) (int, error) {
	identifier, err := envelope.ParseUUID(connectionID)
	if err != nil {
		return 0, ErrConnectionNotFound
	}
	l.Lock()
	defer l.Unlock()
	var exists int
	if err := l.database.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM bank_connections WHERE id = ?", identifier[:],
	).Scan(&exists); err != nil {
		return 0, fmt.Errorf("read bank connection: %w", err)
	}
	if exists == 0 {
		return 0, ErrConnectionNotFound
	}
	now := l.now().UTC().Unix()
	result, err := l.database.ExecContext(ctx, `
		UPDATE bank_accounts SET retired_at = ?, updated_at = ?
		WHERE connection_id = ? AND absent_since IS NOT NULL AND retired_at IS NULL
	`, now, now, identifier[:])
	if err != nil {
		return 0, fmt.Errorf("retire bank accounts: %w", err)
	}
	retired, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count retired bank accounts: %w", err)
	}

	return int(retired), nil
}
