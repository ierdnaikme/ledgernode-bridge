//go:build libsqlite3

package sqlcipher

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	sqlite3 "github.com/mattn/go-sqlite3"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
)

// TestPackagingGate is the assertion half of the SQLCipher packaging gate: the linked library must
// be the pinned SQLCipher build with the pinned provider and the required page settings.
func TestPackagingGate(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	database, _ := openTestDatabase(t, testKey(0x11))

	settings, err := ReadSettings(ctx, database.DB)
	if err != nil {
		t.Fatal(err)
	}
	if settings.Version != ExpectedVersion+" "+ExpectedEdition {
		t.Fatalf("cipher_version = %q", settings.Version)
	}
	if settings.Provider != ExpectedProvider {
		t.Fatalf("cipher_provider = %q", settings.Provider)
	}
	if settings.ProviderVersion != ExpectedProviderVersion {
		t.Fatalf("cipher_provider_version = %q", settings.ProviderVersion)
	}
	if settings.CipherStatus != "1" {
		t.Fatalf("cipher_status = %q", settings.CipherStatus)
	}
	for _, required := range requiredSettings {
		if !containsSetting(settings.CipherSettings, required) {
			t.Fatalf("missing %q in %v", required, settings.CipherSettings)
		}
	}
	for pragma, expected := range requiredPragmas {
		var actual string
		if err := database.QueryRowContext(ctx, "PRAGMA "+pragma).Scan(&actual); err != nil {
			t.Fatalf("%s: %v", pragma, err)
		}
		if !strings.EqualFold(actual, expected) {
			t.Fatalf("pragma %s = %q, want %q", pragma, actual, expected)
		}
	}
	if err := CheckIntegrity(ctx, database.DB); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	// A closed pool must not be reopenable with the wiped key.
	if err := database.PingContext(ctx); err == nil {
		t.Fatal("a closed database still answered a ping")
	}
}

// TestRawKeyMode proves the adapter gives SQLCipher its exact 32-byte raw key. Passing those bytes
// directly to sqlite3_key_v2 selects binary-passphrase mode instead; a database created by the
// adapter must therefore reject that legacy/incorrect interpretation while reopening with Open.
func TestRawKeyMode(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	key := testKey(0x18)
	database, path := openTestDatabase(t, key)
	if _, err := database.ExecContext(ctx, `CREATE TABLE raw_key_probe (v INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(ctx, path, key)
	if err != nil {
		t.Fatalf("raw key did not reopen its database: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}

	legacy := sql.OpenDB(&materialConnector{
		path:         path,
		material:     key[:],
		sqliteDriver: &sqlite3.SQLiteDriver{ConnectHook: configure},
	})
	legacy.SetMaxOpenConns(1)
	defer func() { _ = legacy.Close() }()
	var objects int
	if err := legacy.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema`).Scan(&objects); err == nil {
		t.Fatal("raw-key database opened when the same bytes were interpreted as a binary passphrase")
	}
}

type materialConnector struct {
	path         string
	material     []byte
	sqliteDriver *sqlite3.SQLiteDriver
}

func (c *materialConnector) Connect(_ context.Context) (driver.Conn, error) {
	var connection driver.Conn
	err := withArmedKeyMaterial(c.material, c.path, func() error {
		opened, openErr := c.sqliteDriver.Open(c.path)
		if openErr != nil {
			return openErr
		}
		connection = opened

		return nil
	})

	return connection, err
}

func (c *materialConnector) Driver() driver.Driver {
	return c.sqliteDriver
}

// TestKeyBehavior proves the three key outcomes are distinct where they must be and identical where
// they must be: the correct key opens, and a wrong or absent key fails the same way.
func TestKeyBehavior(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	key := testKey(0x22)
	database, path := openTestDatabase(t, key)
	if _, err := database.ExecContext(ctx, `CREATE TABLE t (v TEXT)`); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(ctx, path, key)
	if err != nil {
		t.Fatalf("correct key rejected: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := Open(ctx, path, testKey(0x23)); !errors.Is(err, ErrNotEncrypted) {
		t.Fatalf("wrong key error = %v, want ErrNotEncrypted", err)
	}
	if _, err := Open(ctx, path, [KeySize]byte{}); err == nil {
		t.Fatal("a zero key was accepted")
	}
}

// TestPlaintextDatabaseIsRejected proves the adapter never falls back to ordinary SQLite. A
// plaintext database is indistinguishable from a wrong key, so no probe becomes an oracle.
func TestPlaintextDatabaseIsRejected(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "plaintext.sqlite")
	plaintext, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plaintext.ExecContext(t.Context(), `CREATE TABLE t (v TEXT)`); err != nil {
		t.Fatal(err)
	}
	if err := plaintext.Close(); err != nil {
		t.Fatal(err)
	}
	header, err := os.ReadFile(path) //nolint:gosec // The path is created inside t.TempDir().
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(header, []byte("SQLite format 3")) {
		t.Fatal("expected the control file to be a plaintext SQLite database")
	}
	if _, err := Open(t.Context(), path, testKey(0x24)); !errors.Is(err, ErrNotEncrypted) {
		t.Fatalf("plaintext database error = %v, want ErrNotEncrypted", err)
	}
}

// TestAtRestCanary is the canary half of the packaging gate: nothing written through the keyed pool
// may appear as plaintext anywhere in the database family, including the rollback journal.
func TestAtRestCanary(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	directory := t.TempDir()
	path := filepath.Join(directory, "state.sqlite")
	canaries := []string{
		"CANARY-account-DE02120300000000202051",
		"CANARY-transaction-Kaffeerösterei-München",
		"CANARY-private-key-material-8f2a1c",
	}
	database, err := Open(ctx, path, testKey(0x33))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, `CREATE TABLE canary (id INTEGER PRIMARY KEY, v TEXT)`); err != nil {
		t.Fatal(err)
	}
	for _, canary := range canaries {
		if _, err := database.ExecContext(ctx, `INSERT INTO canary (v) VALUES (?)`, canary); err != nil {
			t.Fatal(err)
		}
	}

	// An open transaction with uncommitted work forces the DELETE-mode rollback journal to exist on
	// disk, which is the file a naive "encrypt the database" change leaves in plaintext.
	transaction, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transaction.ExecContext(ctx, `INSERT INTO canary (v) VALUES (?)`, "CANARY-journal-uncommitted"); err != nil {
		t.Fatal(err)
	}
	journal := path + "-journal"
	if _, err := os.Stat(journal); err != nil {
		t.Fatalf("expected a rollback journal at %s: %v", journal, err)
	}
	scanForCanaries(t, directory, append(canaries, "CANARY-journal-uncommitted"))
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	scanForCanaries(t, directory, canaries)

	header, err := os.ReadFile(path) //nolint:gosec // The path is created inside t.TempDir().
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasPrefix(header, []byte("SQLite format 3")) {
		t.Fatal("the database exposes a plaintext SQLite header")
	}
}

// TestConcurrentUseIsSerialized exercises the single-connection pool under the race detector.
func TestConcurrentUseIsSerialized(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	database, _ := openTestDatabase(t, testKey(0x44))
	if _, err := database.ExecContext(ctx, `CREATE TABLE counter (id INTEGER PRIMARY KEY, n INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, `INSERT INTO counter (id, n) VALUES (1, 0)`); err != nil {
		t.Fatal(err)
	}
	const workers = 8
	const increments = 25
	var group sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			for range increments {
				if _, err := database.ExecContext(ctx, `UPDATE counter SET n = n + 1 WHERE id = 1`); err != nil {
					errs <- err

					return
				}
			}
		}()
	}
	group.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	var total int
	if err := database.QueryRowContext(ctx, `SELECT n FROM counter WHERE id = 1`).Scan(&total); err != nil {
		t.Fatal(err)
	}
	if total != workers*increments {
		t.Fatalf("counter = %d, want %d", total, workers*increments)
	}
	if err := CheckIntegrity(ctx, database.DB); err != nil {
		t.Fatal(err)
	}
}

func openTestDatabase(t *testing.T, key [KeySize]byte) (*Database, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.sqlite")
	database, err := Open(t.Context(), path, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })

	return database, path
}

func scanForCanaries(t *testing.T, directory string, canaries []string) {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("no files to scan")
	}
	for _, entry := range entries {
		content, err := os.ReadFile(filepath.Join(directory, entry.Name())) //nolint:gosec // Entries are read from the test-owned temporary directory.
		if err != nil {
			t.Fatal(err)
		}
		for _, canary := range canaries {
			if bytes.Contains(content, []byte(canary)) {
				t.Fatalf("%s contains plaintext canary %q", entry.Name(), canary)
			}
		}
	}
}

func testKey(seed byte) [KeySize]byte {
	var key [KeySize]byte
	for index := range key {
		key[index] = seed + byte(index)
	}

	return key
}

// A database that runs out of pages fails with SQLITE_FULL, which carries no errno: it still reads as
// no room, by its code, through durable.IsNoRoom as every caller asks.
func TestFullDatabaseIsNoRoom(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	database, _ := openTestDatabase(t, testKey(0x33))
	defer func() { _ = database.Close() }()
	if _, err := database.ExecContext(ctx, "CREATE TABLE t (b BLOB)"); err != nil {
		t.Fatal(err)
	}
	var pages int
	if err := database.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pages); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, fmt.Sprintf("PRAGMA max_page_count = %d", pages+2)); err != nil {
		t.Fatal(err)
	}
	var err error
	for i := 0; i < 100 && err == nil; i++ {
		_, err = database.ExecContext(ctx, "INSERT INTO t VALUES (zeroblob(2048))")
	}
	var se sqlite3.Error
	if !errors.As(err, &se) || se.Code != sqlite3.ErrFull {
		t.Fatalf("control: want SQLITE_FULL, got %v", err)
	}
	wrapped := fmt.Errorf("fetch: %w", err)
	if !IsFull(wrapped) || !durable.IsNoRoom(wrapped) {
		t.Fatalf("SQLITE_FULL is not no room: %v", err)
	}
	if IsFull(errors.New("database or disk is full")) || durable.IsNoRoom(sqlite3.Error{Code: sqlite3.ErrConstraint}) {
		t.Fatal("no room read from text, or from another code")
	}
	if !durable.IsNoRoom(sqlite3.Error{Code: sqlite3.ErrIoErr, SystemErrno: syscall.ENOSPC}) {
		t.Fatal("an I/O error with ENOSPC is not no room")
	}
}

// A transaction takes the write lock when it begins, so a second writer waits at BEGIN rather than
// failing later, past its busy timeout, on its first write after a read.
func TestTransactionsBeginImmediate(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	first, path := openTestDatabase(t, testKey(0x44))
	second, err := Open(ctx, path, testKey(0x44))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()
	tx, err := first.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	waitCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	other, err := second.BeginTx(waitCtx, nil)
	if err == nil {
		_ = other.Rollback()
		t.Fatal("a second transaction began while the first held the database")
	}
	_ = tx.Rollback()
	// Control: once the first ends, the second begins.
	other, err = second.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("after the first ended: %v", err)
	}
	_ = other.Rollback()
}
