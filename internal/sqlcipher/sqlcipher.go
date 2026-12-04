//go:build libsqlite3

// Package sqlcipher owns the keyed connection to Bridge's encrypted database.
//
// It is the only place that knows how to turn a protected-storage key into an open database. The
// key is applied inside SQLite's own open sequence, never through a DSN or a SQL string, and every
// physical connection is asserted to be a SQLCipher connection with the expected cipher, provider,
// and page settings before the pool is handed to any caller.
package sqlcipher

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"path/filepath"
	"syscall"

	sqlite3 "github.com/mattn/go-sqlite3"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
)

func init() { durable.RegisterNoRoom(IsFull) }

// IsFull reports an error SQLite gave for want of room: SQLITE_FULL, which carries no errno, or an
// error whose system errno is ENOSPC or EDQUOT. It reads the codes, never the text
// (spec/operations.md, section 7).
func IsFull(err error) bool {
	var se sqlite3.Error
	if !errors.As(err, &se) {
		return false
	}
	return se.Code == sqlite3.ErrFull || se.SystemErrno == syscall.ENOSPC || se.SystemErrno == syscall.EDQUOT
}

// KeySize is the length of the raw SQLCipher key. It is derived material, never a passphrase: a
// human string must never reach SQLCipher's passphrase interface.
const KeySize = 32

// ErrNotEncrypted reports a database that cannot be opened as SQLCipher with the supplied key. It
// is one value so a caller cannot distinguish a wrong key from a corrupt or plaintext file.
var ErrNotEncrypted = errors.New("state database is not readable as encrypted storage")

// Database is a keyed SQLCipher pool. Close wipes the retained key after closing the pool.
type Database struct {
	*sql.DB

	connector *keyedConnector
}

// Open opens the encrypted database at path with the supplied raw key.
//
// The pool holds one connection with no expiry: the coordinator owns the key for a bounded active
// window and the process exits on reseal, so nothing may carry key material into another sealed
// epoch.
func Open(ctx context.Context, path string, key [KeySize]byte) (*Database, error) {
	if path == "" {
		return nil, errors.New("empty state database path")
	}
	if allZero(key[:]) {
		return nil, errors.New("refusing to open state with a zero key")
	}
	if err := registerAutoKey(); err != nil {
		return nil, err
	}
	// SQLite reports the absolute filename of an open connection, and the auto-extension compares
	// against it, so the path is resolved once here rather than at every open.
	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve state database path: %w", err)
	}
	connector := newKeyedConnector(absolutePath, key)
	database := &Database{DB: sql.OpenDB(connector), connector: connector}
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	database.SetConnMaxLifetime(0)
	database.SetConnMaxIdleTime(0)

	if err := assertCipher(ctx, database.DB); err != nil {
		return nil, database.closeAfter(asNotEncrypted(err))
	}
	if err := assertReadableSchema(ctx, database.DB); err != nil {
		return nil, database.closeAfter(err)
	}

	return database, nil
}

// Close closes the pool and then wipes the retained key.
func (d *Database) Close() error {
	err := d.DB.Close()
	d.connector.wipe()

	return err
}

func (d *Database) closeAfter(operationError error) error {
	if err := d.Close(); err != nil {
		return errors.Join(operationError, fmt.Errorf("close state database: %w", err))
	}

	return operationError
}

// keyedConnector opens physical connections without registering a process-global driver, so the key
// never enters a package-level driver registry or a connection string this process shares.
type keyedConnector struct {
	path   string
	key    []byte
	driver *sqlite3.SQLiteDriver
}

func newKeyedConnector(path string, key [KeySize]byte) *keyedConnector {
	stored := make([]byte, KeySize)
	copy(stored, key[:])
	connector := &keyedConnector{path: path, key: stored}
	connector.driver = &sqlite3.SQLiteDriver{ConnectHook: configure}

	return connector
}

// Connect arms the key only for the duration of one open. SQLite's auto-extension applies it before
// the driver runs any statement, which is the only point early enough for an existing database.
func (c *keyedConnector) Connect(_ context.Context) (driver.Conn, error) {
	var conn driver.Conn
	err := withArmedKey(c.key, c.path, func() error {
		// Every transaction begins IMMEDIATE: one that reads and then writes would otherwise fail at
		// once with SQLITE_BUSY, ignoring busy_timeout, beside another writer. The driver strips the
		// query from a plain path, so SQLite opens c.path, which the auto-extension compares.
		opened, openErr := c.driver.Open(c.path + "?_txlock=immediate")
		if openErr != nil {
			return openErr
		}
		conn = opened

		return nil
	})
	if err != nil {
		return nil, err
	}

	return conn, nil
}

func (c *keyedConnector) Driver() driver.Driver {
	return c.driver
}

func (c *keyedConnector) wipe() {
	wipe(c.key)
}

// configure applies the durability and confidentiality settings that must hold on every physical
// connection. The key and memory security are already applied by the auto-extension, so everything
// here may read pages.
func configure(conn *sqlite3.SQLiteConn) error {
	for _, statement := range []string{
		"PRAGMA cipher_plaintext_header_size = 0",
		"PRAGMA cipher_log_level = NONE",
		"PRAGMA foreign_keys = ON",
		"PRAGMA busy_timeout = 5000",
		"PRAGMA journal_mode = DELETE",
		"PRAGMA synchronous = EXTRA",
		"PRAGMA temp_store = MEMORY",
		"PRAGMA secure_delete = ON",
	} {
		if _, err := conn.Exec(statement, nil); err != nil {
			return fmt.Errorf("configure state database (%s): %w", statement, err)
		}
	}

	return nil
}

// asNotEncrypted collapses SQLite's "not a database" result into the single indistinguishable
// failure. A wrong key is rejected while the driver applies its own opening pragmas, so the failure
// can surface before the first assertion query rather than at the schema read.
func asNotEncrypted(err error) error {
	var sqliteError sqlite3.Error
	if errors.As(err, &sqliteError) && sqliteError.Code == sqlite3.ErrNotADB {
		return ErrNotEncrypted
	}

	return err
}

func allZero(value []byte) bool {
	var aggregate byte
	for _, item := range value {
		aggregate |= item
	}

	return aggregate == 0
}

func wipe(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
