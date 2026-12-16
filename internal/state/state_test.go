package state

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/sqlcipher"
)

var testNow = time.Unix(1_800_000_000, 0)

func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	var key [sqlcipher.KeySize]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	db, err := sqlcipher.Open(context.Background(), filepath.Join(t.TempDir(), "state.db"), key)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	return db.DB
}

func migratedDB(t *testing.T) *sql.DB {
	t.Helper()
	db := openTestDB(t)
	if err := Migrate(context.Background(), db, testNow); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	return db
}

// The bank tables Bridge keeps from ln-connector. Every schema object on these tables must equal the
// dump of ln-connector's schema byte for byte, and no other object may be added to them.
var keptTables = []string{
	"account_balances",
	"bank_account_identifications",
	"bank_accounts",
	"bank_connections",
	"eb_credentials",
	"fetch_attempts",
	"gocardless_credentials",
	"transaction_reference_collisions",
	"transaction_revision_state",
	"transactions",
}

type schemaObject struct{ kind, name, table, sql string }

func readDump(t *testing.T) map[string]schemaObject {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "ln-connector-schema.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]schemaObject{}
	for line := range strings.SplitSeq(strings.TrimSuffix(string(raw), "\n"), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 4 {
			t.Fatalf("dump line has %d fields", len(f))
		}
		out[f[1]] = schemaObject{f[0], f[1], f[2], strings.ReplaceAll(f[3], `\n`, "\n")}
	}

	return out
}

func readSchema(t *testing.T, db *sql.DB) map[string]schemaObject {
	t.Helper()
	rows, err := db.QueryContext(context.Background(),
		`SELECT type, name, tbl_name, coalesce(sql, '') FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]schemaObject{}
	for rows.Next() {
		var o schemaObject
		if err := rows.Scan(&o.kind, &o.name, &o.table, &o.sql); err != nil {
			t.Fatal(err)
		}
		out[o.name] = o
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	return out
}

// bridgeAdded are objects Bridge adds on the kept tables: indexes ln-connector has no query for.
var bridgeAdded = map[string]bool{"transactions_context_idx": true}

func onKept(objects map[string]schemaObject) []string {
	kept := map[string]bool{}
	for _, name := range keptTables {
		kept[name] = true
	}
	var names []string
	for name, o := range objects {
		if kept[o.table] && !bridgeAdded[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	return names
}

func TestKeptBankTablesEqualLnConnector(t *testing.T) {
	dump := readDump(t)
	got := readSchema(t, migratedDB(t))

	want := onKept(dump)
	for name := range bridgeAdded {
		if _, ok := got[name]; !ok {
			t.Errorf("%s, which Bridge adds, is missing", name)
		}
		if _, ok := dump[name]; ok {
			t.Errorf("%s is in ln-connector's dump too: remove it from bridgeAdded", name)
		}
	}
	if len(want) < len(keptTables) {
		t.Fatalf("the dump holds only %d objects on the kept tables", len(want))
	}
	if have := onKept(got); strings.Join(have, ",") != strings.Join(want, ",") {
		t.Fatalf("objects on the kept tables differ:\n have %v\n want %v", have, want)
	}
	for _, name := range want {
		if got[name] != dump[name] {
			t.Errorf("%s differs from ln-connector's:\n have %q\n want %q", name, got[name].sql, dump[name].sql)
		}
	}

	// Control: the comparison sees a one-byte change.
	changed := dump["transactions"]
	changed.sql += " "
	if got["transactions"] == changed {
		t.Fatal("control: a changed statement compared equal")
	}
	// The dropped tables are gone.
	for _, name := range []string{"exports", "recipients", "unlock_slots", "admin_sessions"} {
		if _, ok := dump[name]; !ok {
			t.Fatalf("control: the dump lacks %s", name)
		}
		if _, ok := got[name]; ok {
			t.Errorf("dropped table %s exists", name)
		}
	}
}

func TestMigrateIsIdempotent(t *testing.T) {
	db := migratedDB(t)
	if err := Migrate(context.Background(), db, testNow); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	v, err := Version(context.Background(), db)
	if err != nil || v != Latest() {
		t.Fatalf("version %d, %v; want %d", v, err, Latest())
	}
	if v, err := Version(context.Background(), openTestDB(t)); err != nil || v != 0 {
		t.Fatalf("fresh database: version %d, %v", v, err)
	}
}

func TestNewerSchemaRefused(t *testing.T) {
	ctx := context.Background()
	db := migratedDB(t)
	// Control: the current schema is accepted.
	if err := Migrate(ctx, db, testNow); err != nil {
		t.Fatalf("control: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (?, 'later', ?, 0)`,
		Latest()+1, strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, db, testNow); !errors.Is(err, ErrFutureSchema) {
		t.Fatalf("migrate: %v, want ErrFutureSchema", err)
	}
	if _, err := Version(ctx, db); !errors.Is(err, ErrFutureSchema) {
		t.Fatalf("version: %v, want ErrFutureSchema", err)
	}
}

func TestChangedMigrationRefused(t *testing.T) {
	ctx := context.Background()
	db := migratedDB(t)
	list := Migrations()
	if err := migrate(ctx, db, list, testNow); err != nil {
		t.Fatalf("control: %v", err)
	}
	list[1].SQL += "\n"
	if err := migrate(ctx, db, list, testNow); !errors.Is(err, ErrMigrationMismatch) {
		t.Fatalf("migrate: %v, want ErrMigrationMismatch", err)
	}
}

func blob(n int, b byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}

	return out
}

func insertSlot(db *sql.DB, kind string, id byte) error {
	var recipient any
	var memory, passes, threads, salt any
	switch kind {
	case "device":
		recipient = blob(16, id)
	case "passphrase":
		memory, passes, threads, salt = 262144, 3, 1, blob(16, id)
	}
	_, err := db.ExecContext(context.Background(), `INSERT INTO slots(slot_id, kind, recipient_id, public_key,
        wrapper_enc, wrapper_ct, argon2_memory_kib, argon2_passes, argon2_parallelism, argon2_salt, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
		blob(16, id), kind, recipient, blob(65, 4), blob(65, 4), blob(48, 1), memory, passes, threads, salt)

	return err
}

func TestOnePassphraseAndOneRecoverySlot(t *testing.T) {
	db := migratedDB(t)
	// Control: one of each kind, and two devices, are stored.
	for i, kind := range []string{"passphrase", "recovery", "device", "device"} {
		if err := insertSlot(db, kind, byte(i+1)); err != nil {
			t.Fatalf("control: %s slot: %v", kind, err)
		}
	}
	if err := insertSlot(db, "passphrase", 9); err == nil || !strings.Contains(err.Error(), "UNIQUE") {
		t.Fatalf("second passphrase slot: %v", err)
	}
	if err := insertSlot(db, "recovery", 10); err == nil || !strings.Contains(err.Error(), "UNIQUE") {
		t.Fatalf("second recovery slot: %v", err)
	}
	// A passphrase slot without its salt is refused by its checks.
	if _, err := db.ExecContext(context.Background(), `DELETE FROM slots WHERE kind = 'passphrase'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(context.Background(), `INSERT INTO slots(slot_id, kind, public_key, wrapper_enc,
        wrapper_ct, created_at) VALUES (?, 'passphrase', ?, ?, ?, 0)`,
		blob(16, 11), blob(65, 4), blob(65, 4), blob(48, 1)); err == nil {
		t.Fatal("a passphrase slot without a salt was stored")
	}
}

func insertDelivery(db *sql.DB, id, recipient byte, state string) error {
	var ended, count any = nil, 0
	if state == "settled" || state == "void" {
		ended = 1
	}
	if state != "building" {
		count = 1
	}
	_, err := db.ExecContext(context.Background(), `INSERT INTO deliveries(delivery_id, recipient_id, state,
        created_at, ended_at, batch_count, from_revision, to_revision) VALUES (?, ?, ?, 0, ?, ?, 0, 1)`,
		blob(16, id), blob(16, recipient), state, ended, count)

	return err
}

func TestOneLiveDeliveryPerPairing(t *testing.T) {
	db := migratedDB(t)
	// Control: ended deliveries do not count, and another pairing has its own.
	for i, d := range []struct {
		recipient byte
		state     string
	}{{1, "settled"}, {1, "void"}, {1, "building"}, {2, "open"}} {
		if err := insertDelivery(db, byte(i+1), d.recipient, d.state); err != nil {
			t.Fatalf("control: %s delivery: %v", d.state, err)
		}
	}
	for _, state := range []string{"building", "open"} {
		if err := insertDelivery(db, 9, 1, state); err == nil || !strings.Contains(err.Error(), "UNIQUE") {
			t.Fatalf("second live delivery (%s): %v", state, err)
		}
	}
	if _, err := db.ExecContext(context.Background(),
		`UPDATE deliveries SET state = 'open', batch_count = 1 WHERE delivery_id = ?`, blob(16, 3)); err != nil {
		t.Fatalf("building to open: %v", err)
	}
	if err := insertDelivery(db, 9, 1, "building"); err == nil {
		t.Fatal("a building delivery beside an open one was stored")
	}
}

func TestSingletonRowsExist(t *testing.T) {
	db := migratedDB(t)
	for _, q := range []string{
		`SELECT last_revision FROM transaction_revision_state WHERE singleton = 1`,
		`SELECT rotation_owed FROM vault_state WHERE singleton = 1`,
	} {
		var v int
		if err := db.QueryRowContext(context.Background(), q).Scan(&v); err != nil || v != 0 {
			t.Fatalf("%s: %d, %v", q, v, err)
		}
	}
}
