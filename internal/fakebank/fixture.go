//go:build fakebank

package fakebank

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
)

// Installation is what Install created.
type Installation struct {
	// ConnectionID is the connection's ID as the fetch takes it.
	ConnectionID string
	// AccountKey is the account's source account key.
	AccountKey [16]byte
}

// Install creates the fake connection and its one account for a scenario and a provider, as a
// completed bank authorization would have left them. The IDs depend only on the scenario and
// the provider, so two installs of the same pair are the same.
func Install(ctx context.Context, database *sql.DB, scenario Scenario, provider string, now time.Time) (Installation, error) {
	if provider != EnableBanking && provider != GoCardless {
		return Installation{}, fmt.Errorf("fakebank: unknown provider %q", provider)
	}
	if _, err := New(scenario, now); err != nil {
		return Installation{}, err
	}
	seed := string(scenario) + "/" + provider
	connection := fixedID("connection/" + seed)
	account := fixedID("account/" + seed)
	created := now.UTC().Unix()
	var institution any
	if provider == GoCardless {
		institution = "FAKE_INSTITUTION"
	}
	name := "FAKE everyday"
	if scenario == EmptyAccountName {
		name = ""
	}

	tx, err := database.BeginTx(ctx, nil)
	if err != nil {
		return Installation{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO bank_connections(
			id, eb_session_id, aspsp_name, aspsp_country, valid_until, created_at, updated_at,
			provider, institution_id
		) VALUES (?, 'FAKE-SESSION', 'FAKE bank', 'DE', ?, ?, ?, ?, ?)
	`, connection[:], now.UTC().AddDate(0, 3, 0).Unix(), created, created, provider, institution); err != nil {
		return Installation{}, fmt.Errorf("fakebank: create the connection: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO bank_accounts(
			source_account_key, connection_id, eb_account_uid, identification_hash, name,
			currency, iban_masked, needs_review, created_at, updated_at
		) VALUES (?, ?, ?, NULL, ?, 'EUR', 'XX00 **** 0001', 0, ?, ?)
	`, account[:], connection[:], AccountUID, name, created, created); err != nil {
		return Installation{}, fmt.Errorf("fakebank: create the account: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Installation{}, err
	}
	return Installation{ConnectionID: envelope.FormatUUID(connection), AccountKey: account}, nil
}

// fixedID derives a deterministic 16-byte identifier from a label.
func fixedID(label string) [16]byte {
	sum := sha256.Sum256([]byte("fakebank/" + label))
	var id [16]byte
	copy(id[:], sum[:16])
	return id
}
