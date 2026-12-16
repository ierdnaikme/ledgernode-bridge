package banking

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// ErrConnectionNotFound is returned when a renewal names a connection that does not exist.
var ErrConnectionNotFound = errors.New("bank connection was not found")

// ConnectionWrite is one authorized bank connection, new or renewed. SessionID is the provider's
// authorization handle (an Enable Banking session ID or a GoCardless requisition ID). InstitutionID
// and MaxHistoricalDays are empty and nil for Enable Banking.
type ConnectionWrite struct {
	Provider          string
	Renewal           *[16]byte
	SessionID         string
	BankName          string
	Country           string
	InstitutionID     string
	MaxHistoricalDays *int
	ValidUntil        time.Time
}

// Outcome counts what persisting one authorization did to the connection's accounts. NeedsReview
// counts incoming accounts that were ambiguous; Absent counts retained accounts the renewal did not
// carry, which are marked no longer shared because their provider UID is no longer fetchable.
type Outcome struct {
	Added       int
	Matched     int
	NeedsReview int
	Absent      int
}

// UpsertConnection inserts a connection, or renews the one named by write.Renewal in place, and
// returns its ID plus the session ID the renewal overwrote so the caller can clean up the
// superseded authorization. The session ID is empty for a new connection and for reconnecting a
// disconnected one, whose stored session is only the disconnect placeholder: there is nothing left
// to clean up.
func UpsertConnection(
	ctx context.Context,
	transaction *sql.Tx,
	write ConnectionWrite,
	now time.Time,
	newID func() ([16]byte, error),
) ([16]byte, string, error) {
	var expiry any
	if !write.ValidUntil.IsZero() {
		expiry = write.ValidUntil.Unix()
	}
	if write.Renewal != nil {
		var previous string
		err := transaction.QueryRowContext(ctx,
			"SELECT eb_session_id FROM bank_connections WHERE id = ? AND provider = ?",
			write.Renewal[:], write.Provider,
		).Scan(&previous)
		if errors.Is(err, sql.ErrNoRows) {
			return [16]byte{}, "", ErrConnectionNotFound
		}
		if err != nil {
			return [16]byte{}, "", fmt.Errorf("read bank connection: %w", err)
		}
		result, err := transaction.ExecContext(ctx, `
			UPDATE bank_connections
			SET eb_session_id = ?, institution_id = ?, max_historical_days = ?, valid_until = ?,
			    updated_at = ?, disconnected_at = NULL, revocation_confirmed = 0, next_fetch_at = NULL
			WHERE id = ? AND provider = ?
		`, write.SessionID, nullableText(write.InstitutionID), nullableInt(write.MaxHistoricalDays),
			expiry, now.Unix(), write.Renewal[:], write.Provider)
		if err != nil {
			return [16]byte{}, "", fmt.Errorf("update bank connection: %w", err)
		}
		if affected, err := result.RowsAffected(); err != nil || affected != 1 {
			return [16]byte{}, "", ErrConnectionNotFound
		}

		if previous == DisconnectedSessionID {
			previous = ""
		}

		return *write.Renewal, previous, nil
	}
	connectionID, err := newID()
	if err != nil {
		return [16]byte{}, "", err
	}
	if _, err := transaction.ExecContext(ctx, `
		INSERT INTO bank_connections(
			id, provider, eb_session_id, aspsp_name, aspsp_country, institution_id,
			max_historical_days, valid_until, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, connectionID[:], write.Provider, write.SessionID, write.BankName, write.Country,
		nullableText(write.InstitutionID), nullableInt(write.MaxHistoricalDays),
		expiry, now.Unix(), now.Unix()); err != nil {
		return [16]byte{}, "", fmt.Errorf("store bank connection: %w", err)
	}

	return connectionID, "", nil
}

// PersistAccounts reconciles the incoming accounts against the connection's retained accounts and
// writes the result: matched accounts keep their source key, new ones get one from newKey,
// ambiguous ones are flagged for review, and retained accounts the authorization no longer carries
// are marked no longer shared.
func PersistAccounts(
	ctx context.Context,
	transaction *sql.Tx,
	connectionID [16]byte,
	incoming []Account,
	now time.Time,
	newKey func() ([16]byte, error),
) (Outcome, error) {
	existing, err := loadExistingAccounts(ctx, transaction, connectionID)
	if err != nil {
		return Outcome{}, err
	}
	outcome := ReconcileAccounts(incoming, existing)
	if err := applyReconciliation(ctx, transaction, connectionID, incoming, outcome, now, newKey); err != nil {
		return Outcome{}, err
	}

	return Outcome{
		Added:       len(outcome.Inserted),
		Matched:     len(outcome.Matched),
		NeedsReview: len(outcome.Ambiguous),
		Absent:      len(outcome.Absent),
	}, nil
}

func loadExistingAccounts(ctx context.Context, transaction *sql.Tx, connectionID [16]byte) ([]ExistingAccount, error) {
	rows, err := transaction.QueryContext(ctx, `
		SELECT a.source_account_key, a.eb_account_uid, i.identification_hash
		FROM bank_accounts a
		LEFT JOIN bank_account_identifications i
			ON i.source_account_key = a.source_account_key
		WHERE a.connection_id = ?
		ORDER BY a.created_at
	`, connectionID[:])
	if err != nil {
		return nil, fmt.Errorf("read bank accounts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	order := make([][16]byte, 0, 8)
	indexed := make(map[[16]byte]*ExistingAccount)
	for rows.Next() {
		var key []byte
		var uid string
		var hash sql.NullString
		if err := rows.Scan(&key, &uid, &hash); err != nil {
			return nil, fmt.Errorf("scan bank account: %w", err)
		}
		if len(key) != 16 {
			return nil, fmt.Errorf("stored bank account is invalid")
		}
		var identifier [16]byte
		copy(identifier[:], key)
		account, known := indexed[identifier]
		if !known {
			account = &ExistingAccount{Key: identifier, UID: uid, Aliases: make(map[string]struct{})}
			indexed[identifier] = account
			order = append(order, identifier)
		}
		if hash.Valid && hash.String != "" {
			account.Aliases[hash.String] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate bank accounts: %w", err)
	}
	accounts := make([]ExistingAccount, 0, len(order))
	for _, identifier := range order {
		accounts = append(accounts, *indexed[identifier])
	}

	return accounts, nil
}

func applyReconciliation(
	ctx context.Context,
	transaction *sql.Tx,
	connectionID [16]byte,
	incoming []Account,
	outcome Reconciliation,
	now time.Time,
	newKey func() ([16]byte, error),
) error {
	// Two-phase UID rewrite: a bank may swap account UIDs between renewals, and the per-connection
	// uniqueness constraint must hold at every statement boundary.
	for _, key := range outcome.Matched {
		if _, err := transaction.ExecContext(ctx,
			"UPDATE bank_accounts SET eb_account_uid = ? WHERE source_account_key = ?",
			"pending:"+hex.EncodeToString(key[:]), key[:],
		); err != nil {
			return fmt.Errorf("stage bank account: %w", err)
		}
	}
	// A clean match restores a flagged, absent, or retired account: it now carries a live UID and an
	// unambiguous identity.
	for index, key := range outcome.Matched {
		account := incoming[index]
		if _, err := transaction.ExecContext(ctx, `
			UPDATE bank_accounts
			SET eb_account_uid = ?, identification_hash = ?, name = ?, currency = ?,
			    iban_masked = ?, needs_review = 0, absent_since = NULL, retired_at = NULL,
			    updated_at = ?
			WHERE source_account_key = ?
		`, account.UID, nullableText(account.PrimaryAlias), account.Name, account.Currency,
			account.MaskedIdentifier, now.Unix(), key[:]); err != nil {
			return fmt.Errorf("update bank account: %w", err)
		}
		if err := storeAliases(ctx, transaction, key, account, now); err != nil {
			return err
		}
	}
	for _, index := range outcome.Inserted {
		account := incoming[index]
		key, err := newKey()
		if err != nil {
			return err
		}
		if _, err := transaction.ExecContext(ctx, `
			INSERT INTO bank_accounts(
				source_account_key, connection_id, eb_account_uid, identification_hash,
				name, currency, iban_masked, needs_review, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
		`, key[:], connectionID[:], account.UID, nullableText(account.PrimaryAlias),
			account.Name, account.Currency, account.MaskedIdentifier,
			now.Unix(), now.Unix()); err != nil {
			return fmt.Errorf("store bank account: %w", err)
		}
		if err := storeAliases(ctx, transaction, key, account, now); err != nil {
			return err
		}
	}
	// Review runs after the matched rewrite so a key that matched but is also contested stays flagged.
	for key := range outcome.Review {
		if _, err := transaction.ExecContext(ctx,
			"UPDATE bank_accounts SET needs_review = 1, updated_at = ? WHERE source_account_key = ?",
			now.Unix(), key[:],
		); err != nil {
			return fmt.Errorf("flag bank account for review: %w", err)
		}
	}
	// An absent account keeps the date a renewal first left it out, and an administrator's retirement
	// survives further renewals that still leave it out.
	for _, key := range outcome.Absent {
		if _, err := transaction.ExecContext(ctx, `
			UPDATE bank_accounts SET absent_since = COALESCE(absent_since, ?), updated_at = ?
			WHERE source_account_key = ?
		`, now.Unix(), now.Unix(), key[:]); err != nil {
			return fmt.Errorf("mark bank account no longer shared: %w", err)
		}
	}

	return nil
}

func storeAliases(
	ctx context.Context,
	transaction *sql.Tx,
	key [16]byte,
	account Account,
	now time.Time,
) error {
	for _, alias := range account.Aliases {
		if _, err := transaction.ExecContext(ctx, `
			INSERT OR IGNORE INTO bank_account_identifications(
				source_account_key, identification_hash, first_seen_at
			) VALUES (?, ?, ?)
		`, key[:], alias, now.Unix()); err != nil {
			return fmt.Errorf("store account identification: %w", err)
		}
	}

	return nil
}

func nullableText(value string) any {
	if value == "" {
		return nil
	}

	return value
}

func nullableInt(value *int) any {
	if value == nil {
		return nil
	}

	return *value
}
