package vault

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

func copyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		target := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		b, err := os.ReadFile(path) //nolint:gosec // the test's own directory
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o600) //nolint:gosec // the test's own directory
	})
	if err != nil {
		t.Fatal(err)
	}
}

func setting(t *testing.T, s *Session, value string) {
	t.Helper()
	if _, err := s.DB().ExecContext(context.Background(),
		`INSERT OR REPLACE INTO settings(key, value, updated_at) VALUES ('test', ?, 0)`, value); err != nil {
		t.Fatal(err)
	}
}

// abandon closes the database the way a killed process leaves it: no checksum file, marks in place.
func abandon(t *testing.T, s *Session) {
	t.Helper()
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	s.db = nil
	s.lock.release()
}

func TestCopyTakenWhileOpenRefused(t *testing.T) {
	root := setup(t)
	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	setting(t, s, "while open")
	torn := vaultfs.Root{Data: filepath.Join(t.TempDir(), "data"), Identity: root.Identity}
	copyTree(t, root.Data, torn.Data)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := open(t, torn, testPassphrase); !errors.Is(err, ErrTornCopy) {
		t.Fatalf("copy taken while open: %v", err)
	}
	if g, err := TornGeneration(torn); err != nil || g == "" {
		t.Fatalf("torn generation %q, %v", g, err)
	}

	// Control: a copy taken while the vault is closed opens.
	closed := vaultfs.Root{Data: filepath.Join(t.TempDir(), "data"), Identity: root.Identity}
	copyTree(t, root.Data, closed.Data)
	if g, err := TornGeneration(closed); err != nil || g != "" {
		t.Fatalf("control: torn generation %q, %v", g, err)
	}
	if _, err := open(t, closed, testPassphrase); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// pointsOf lists the fault points a function passes, in order.
func pointsOf(t *testing.T, run func() error) []string {
	t.Helper()
	var names []string
	restore := durable.SetHooks(durable.Hooks{Point: func(name string) error {
		names = append(names, name)
		return nil
	}})
	defer restore()
	if err := run(); err != nil {
		t.Fatal(err)
	}
	return names
}

func TestCrashAtEveryStepOfOpenAndClose(t *testing.T) {
	openClose := func(root vaultfs.Root) error {
		s, err := Open(context.Background(), root, Passphrase(testPassphrase), testNow)
		if err != nil {
			return err
		}
		if _, err := s.DB().ExecContext(context.Background(),
			`INSERT OR REPLACE INTO settings(key, value, updated_at) VALUES ('test', 'x', 0)`); err != nil {
			return err
		}
		return s.Close()
	}
	first := setup(t)
	points := pointsOf(t, func() error { return openClose(first) })
	t.Logf("%d fault points: %v", len(points), points)
	if len(points) < 6 {
		t.Fatalf("only %d fault points: %v", len(points), points)
	}
	for i, name := range points {
		root := setup(t)
		n := 0
		restore := durable.SetHooks(durable.Hooks{Point: func(string) error {
			n++
			if n == i+1 {
				return durable.ErrCrash
			}
			return nil
		}})
		err := openClose(root)
		restore()
		if !durable.IsCrash(err) {
			t.Fatalf("point %d (%s): %v, want a crash", i, name, err)
		}
		if err := openClose(root); err != nil {
			t.Fatalf("after a crash at %s: %v", name, err)
		}
		if err := openClose(root); err != nil {
			t.Fatalf("second open after a crash at %s: %v", name, err)
		}
	}
}

func TestCrashWithLostIdentityRefusedThenAccepted(t *testing.T) {
	root := setup(t)
	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	setting(t, s, "before the crash")
	abandon(t, s)

	// Control: with its own /identity, the crash is recognised and the vault opens.
	here := vaultfs.Root{Data: filepath.Join(t.TempDir(), "data"), Identity: filepath.Join(t.TempDir(), "identity")}
	copyTree(t, root.Data, here.Data)
	copyTree(t, root.Identity, here.Identity)
	if _, err := open(t, here, testPassphrase); err != nil {
		t.Fatalf("control: %v", err)
	}

	lost := vaultfs.Root{Data: root.Data, Identity: t.TempDir()}
	if _, err := open(t, lost, testPassphrase); !errors.Is(err, ErrTornCopy) {
		t.Fatalf("crash with a lost /identity: %v", err)
	}
	if _, err := AcceptCopy(context.Background(), lost, Passphrase([]byte("not the passphrase at all"))); !errors.Is(err, ErrWrongCredential) {
		t.Fatalf("accept-copy with a wrong passphrase: %v", err)
	}
	if _, err := open(t, lost, testPassphrase); !errors.Is(err, ErrTornCopy) {
		t.Fatalf("a refused accept-copy changed something: %v", err)
	}
	gen, err := AcceptCopy(context.Background(), lost, Passphrase(testPassphrase))
	if err != nil {
		t.Fatalf("accept-copy: %v", err)
	}
	if p, _ := lost.ReadPointer(); gen != p.Current {
		t.Fatalf("accept-copy named %s, current is %s", gen, p.Current)
	}
	s, err = open(t, lost, testPassphrase)
	if err != nil {
		t.Fatalf("open after accept-copy: %v", err)
	}
	var v string
	if err := s.DB().QueryRowContext(context.Background(), `SELECT value FROM settings WHERE key = 'test'`).Scan(&v); err != nil || v != "before the crash" {
		t.Fatalf("setting %q, %v", v, err)
	}
}

func TestAcceptCopyRefusesDamagedDatabase(t *testing.T) {
	root := setup(t)
	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	abandon(t, s)
	lost := vaultfs.Root{Data: root.Data, Identity: t.TempDir()}
	p, err := lost.ReadPointer()
	if err != nil {
		t.Fatal(err)
	}
	// Control: the same files, undamaged, are accepted.
	twin := vaultfs.Root{Data: filepath.Join(t.TempDir(), "data"), Identity: t.TempDir()}
	copyTree(t, lost.Data, twin.Data)
	if _, err := AcceptCopy(context.Background(), twin, Passphrase(testPassphrase)); err != nil {
		t.Fatalf("control: %v", err)
	}
	// Damage one page past the header: SQLCipher's page check fails.
	path := lost.DatabasePath(p.Current)
	b, err := os.ReadFile(path) //nolint:gosec // the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	if len(b) < 3*4096 {
		t.Fatalf("database of %d bytes", len(b))
	}
	b[2*4096+100] ^= 0xff
	if err := os.WriteFile(path, b, 0o600); err != nil { //nolint:gosec // the test's own directory
		t.Fatal(err)
	}
	if _, err := AcceptCopy(context.Background(), lost, Passphrase(testPassphrase)); err == nil {
		t.Fatal("a damaged database was accepted")
	}
	if _, err := lost.ReadChecksums(p.Current); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused accept-copy wrote a checksum file: %v", err)
	}
}
