// Package statetest opens a migrated, encrypted state database for the tests of packages that read
// and write bank data. Production code opens the database only through the vault.
package statetest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/sqlcipher"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
)

// Open creates dir if needed, opens dir/state.db under a new random key, and migrates it to the
// latest schema. Opening the same dir twice gives two unrelated keys, so the second open fails.
func Open(dir string) (*sql.DB, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var key [sqlcipher.KeySize]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, err
	}
	ctx := context.Background()
	database, err := sqlcipher.Open(ctx, filepath.Join(dir, "state.db"), key)
	if err != nil {
		return nil, err
	}
	if err := state.Migrate(ctx, database.DB, time.Now().UTC()); err != nil {
		_ = database.Close()
		return nil, fmt.Errorf("migrate the test database: %w", err)
	}
	return database.DB, nil
}
