//go:build libsqlite3

package sqlcipher

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// An attached database must read back EXTRA. The control attaches the same way without the setting
// and reads FULL, which is the trap: a PRAGMA without a schema name sets main only.
func TestAttachedSchemaReadsExtra(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	database, _ := openTestDatabase(t, testKey(0x40))

	var main string
	if err := database.QueryRowContext(ctx, `PRAGMA main.synchronous`).Scan(&main); err != nil || main != "3" {
		t.Fatalf("main.synchronous = %q (%v), want 3", main, err)
	}

	candidate := filepath.Join(t.TempDir(), "candidate.db")
	if err := database.AttachEncrypted(ctx, CandidateSchema, candidate, testKey(0x41)); err != nil {
		t.Fatal(err)
	}
	for _, s := range schemaSettings {
		var got string
		if err := database.QueryRowContext(ctx, `PRAGMA candidate.`+s.name).Scan(&got); err != nil || got != s.want {
			t.Errorf("candidate.%s = %q (%v), want %s", s.name, got, err, s.want)
		}
	}
	if err := database.Detach(ctx, CandidateSchema); err != nil {
		t.Fatal(err)
	}

	// Control: a keyed ATTACH alone leaves the schema at FULL.
	raw := rawKeyLiteral(testKey(0x41))
	if _, err := database.ExecContext(ctx, `ATTACH DATABASE ? AS candidate KEY ?`, candidate, string(raw)); err != nil {
		t.Fatal(err)
	}
	var plain string
	if err := database.QueryRowContext(ctx, `PRAGMA candidate.synchronous`).Scan(&plain); err != nil {
		t.Fatal(err)
	}
	if plain != "2" {
		t.Fatalf("control: an attach without the setting reads %q; the test no longer shows the trap", plain)
	}
}

// A sort large enough to spill must write no temporary file. The control turns temp_store to FILE
// for the same sort and must see a temporary file in the watched directory, or the probe proves
// nothing. Open file descriptors are the only way to see SQLite's temporary files, which it unlinks
// as soon as it opens them, so this runs on Linux only.
func TestLargeSortWritesNoTemporaryFile(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("not run: needs /proc/self/fd (Linux)")
	}
	dir := t.TempDir()
	t.Setenv("SQLITE_TMPDIR", dir)
	ctx := t.Context()
	database, _ := openTestDatabase(t, testKey(0x42))
	if _, err := database.ExecContext(ctx, `PRAGMA cache_size = 16`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, `CREATE TABLE t (v BLOB);
		WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 200000)
		INSERT INTO t SELECT randomblob(100) FROM n`); err != nil {
		t.Fatal(err)
	}

	if seen := sortWhileWatching(ctx, t, database, dir); seen {
		t.Fatal("a sort with temp_store = MEMORY opened a temporary file")
	}

	if _, err := database.ExecContext(ctx, `PRAGMA temp_store = FILE`); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = database.ExecContext(context.Background(), `PRAGMA temp_store = MEMORY`) }()
	if seen := sortWhileWatching(ctx, t, database, dir); !seen {
		t.Fatal("control: temp_store = FILE opened no temporary file; the probe proves nothing")
	}
}

func sortWhileWatching(ctx context.Context, t *testing.T, database *Database, dir string) bool {
	t.Helper()
	var seen atomic.Bool
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			entries, _ := os.ReadDir("/proc/self/fd")
			for _, e := range entries {
				target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
				if err == nil && strings.HasPrefix(target, dir) {
					seen.Store(true)
				}
			}
			time.Sleep(time.Millisecond)
		}
	}()
	rows, err := database.QueryContext(ctx, `SELECT v FROM t ORDER BY v`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
	}
	_ = rows.Close()
	close(stop)
	wg.Wait()
	return seen.Load()
}
