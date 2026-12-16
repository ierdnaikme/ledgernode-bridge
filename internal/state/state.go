// Package state holds the vault database's schema and the runner that applies it.
//
// The schema is a list of numbered migrations. A ledger table records each one that was applied, with
// its name and the SHA-256 of its text, and a database whose ledger is not a prefix of the compiled
// list is refused: a newer schema, as an older image finds after an upgrade, with ErrFutureSchema; a
// gap or a changed migration with ErrMigrationMismatch.
package state

import (
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

var (
	// ErrFutureSchema reports a database written by a newer Bridge.
	ErrFutureSchema = errors.New("state: the database's schema is newer than this program")
	// ErrMigrationMismatch reports a ledger that is not a prefix of the compiled migrations.
	ErrMigrationMismatch = errors.New("state: the database's migrations differ from this program's")
)

//go:embed migrations/001_bank.sql
var bankSQL string

//go:embed migrations/002_vault.sql
var vaultSQL string

//go:embed migrations/003_outbox.sql
var outboxSQL string

//go:embed migrations/004_context.sql
var contextSQL string

// Migration is one numbered step of the schema.
type Migration struct {
	Version int
	Name    string
	SQL     string
}

var compiled = []Migration{
	{Version: 1, Name: "bank", SQL: bankSQL},
	{Version: 2, Name: "vault", SQL: vaultSQL},
	{Version: 3, Name: "outbox", SQL: outboxSQL},
	{Version: 4, Name: "context", SQL: contextSQL},
}

// Migrations returns a copy of the compiled migrations, in order.
func Migrations() []Migration {
	m := activeMigrations()
	return append([]Migration(nil), m...)
}

// Latest is the version a fully migrated database has.
func Latest() int { return len(activeMigrations()) }

const ledgerSQL = `CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY CHECK(version >= 1),
    name TEXT NOT NULL,
    checksum TEXT NOT NULL CHECK(length(checksum) = 64),
    applied_at INTEGER NOT NULL
) STRICT`

// Version returns how many migrations the database has, after checking its ledger. A database without
// a ledger has none.
func Version(ctx context.Context, db *sql.DB) (int, error) {
	var tables int
	if err := db.QueryRowContext(ctx,
		`SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = 'schema_migrations'`,
	).Scan(&tables); err != nil {
		return 0, fmt.Errorf("state: look for the migration ledger: %w", err)
	}
	if tables == 0 {
		return 0, nil
	}

	return verifyLedger(ctx, db, activeMigrations())
}

// Migrate applies every compiled migration the database lacks, each in its own transaction with its
// ledger row. It refuses a newer or a different schema before it changes anything.
func Migrate(ctx context.Context, db *sql.DB, now time.Time) error {
	return migrate(ctx, db, activeMigrations(), now)
}

func migrate(ctx context.Context, db *sql.DB, list []Migration, now time.Time) error {
	if _, err := db.ExecContext(ctx, ledgerSQL); err != nil {
		return fmt.Errorf("state: create the migration ledger: %w", err)
	}
	applied, err := verifyLedger(ctx, db, list)
	if err != nil {
		return err
	}
	for _, m := range list[applied:] {
		if err := apply(ctx, db, m, now); err != nil {
			return err
		}
	}

	return nil
}

// verifyLedger returns N when the ledger is exactly migrations 1 to N of list, names and checksums
// included, and an error otherwise.
func verifyLedger(ctx context.Context, db *sql.DB, list []Migration) (int, error) {
	for i, m := range list {
		if m.Version != i+1 {
			return 0, fmt.Errorf("%w: compiled migrations are not numbered 1 to %d", ErrMigrationMismatch, len(list))
		}
	}
	rows, err := db.QueryContext(ctx, `SELECT version, name, checksum FROM schema_migrations ORDER BY version`)
	if err != nil {
		return 0, fmt.Errorf("state: read the migration ledger: %w", err)
	}
	defer func() { _ = rows.Close() }()
	count := 0
	for rows.Next() {
		var version int
		var name, checksum string
		if err := rows.Scan(&version, &name, &checksum); err != nil {
			return 0, fmt.Errorf("state: read the migration ledger: %w", err)
		}
		if version > len(list) {
			return 0, fmt.Errorf("%w: version %d", ErrFutureSchema, version)
		}
		count++
		if version != count {
			return 0, fmt.Errorf("%w: the ledger skips to version %d", ErrMigrationMismatch, version)
		}
		m := list[version-1]
		if name != m.Name || checksum != checksumOf(m.SQL) {
			return 0, fmt.Errorf("%w: version %d", ErrMigrationMismatch, version)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("state: read the migration ledger: %w", err)
	}

	return count, nil
}

func apply(ctx context.Context, db *sql.DB, m Migration, now time.Time) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("state: begin migration %d: %w", m.Version, err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
		return fmt.Errorf("state: migration %d: %w", m.Version, err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (?, ?, ?, ?)`,
		m.Version, m.Name, checksumOf(m.SQL), now.Unix(),
	); err != nil {
		return fmt.Errorf("state: record migration %d: %w", m.Version, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("state: commit migration %d: %w", m.Version, err)
	}

	return nil
}

func checksumOf(text string) string {
	sum := sha256.Sum256([]byte(text))

	return hex.EncodeToString(sum[:])
}
