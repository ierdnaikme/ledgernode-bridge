package vault

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

var (
	testNow        = time.Unix(1_800_000_000, 0)
	testPassphrase = []byte("correct horse battery staple")
	argonRuns      atomic.Int32
)

// Tests run Argon2id at its lowest accepted cost, and count its runs.
func TestMain(m *testing.M) {
	newArgon2 = func(salt []byte) unlock.Argon2 {
		return unlock.Argon2{MemoryKiB: unlock.MinMemoryKiB, Passes: unlock.MinPasses, Parallelism: 1, Salt: salt}
	}
	run := passphraseCredential
	passphraseCredential = func(p []byte, a unlock.Argon2) ([]byte, error) {
		argonRuns.Add(1)
		return run(p, a)
	}
	os.Exit(m.Run())
}

func testRoot(t *testing.T) vaultfs.Root {
	t.Helper()
	d := t.TempDir()
	return vaultfs.Root{Data: filepath.Join(d, "data"), Identity: filepath.Join(d, "identity")}
}

func setup(t *testing.T) vaultfs.Root {
	t.Helper()
	root := testRoot(t)
	if _, err := Setup(context.Background(), root, testPassphrase, testNow); err != nil {
		t.Fatalf("setup: %v", err)
	}
	return root
}

func open(t *testing.T, root vaultfs.Root, p []byte) (*Session, error) {
	t.Helper()
	s, err := Open(context.Background(), root, Passphrase(p), testNow)
	if err == nil {
		t.Cleanup(func() { _ = s.Close() })
	}
	return s, err
}

func TestSetupThenOpen(t *testing.T) {
	root := testRoot(t)
	id, err := Setup(context.Background(), root, testPassphrase, testNow)
	if err != nil {
		t.Fatal(err)
	}
	p, err := root.ReadPointer()
	if err != nil || p.Keep != "" {
		t.Fatalf("pointer %+v, %v", p, err)
	}
	for _, path := range []string{root.DatabasePath(p.Current), root.GatePath(p.Current), root.ChecksumsPath(p.Current), root.BridgeKeyPath()} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("missing %s: %v", filepath.Base(path), err)
		}
	}
	if !markers.HasDir(root, id) {
		t.Fatal("no markers' directory")
	}
	if ids, err := markers.List(root, id); err != nil || len(ids) != 0 {
		t.Fatalf("markers %v, %v", ids, err)
	}

	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if s.ConnectorID() != id || s.Epoch() != FirstEpoch || s.Generation() != p.Current {
		t.Fatalf("session %v %d %s", s.ConnectorID(), s.Epoch(), s.Generation())
	}
	var n int
	if err := s.DB().QueryRowContext(context.Background(),
		`SELECT count(*) FROM private_keys WHERE name = 'bank_data' AND length(private_key) = 32`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("bank-data key: %d, %v", n, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	stored, err := root.ReadChecksums(p.Current)
	if err != nil {
		t.Fatal(err)
	}
	now, err := root.ComputeChecksums(p.Current)
	if err != nil || !stored.Equal(now) {
		t.Fatalf("checksum file does not match the closed files: %v", err)
	}
	// The bridge key stays the same once made.
	k1, err := LoadBridgeKey(root)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadBridgeKey(root)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("bridge key changed: %v", err)
	}
}

func TestWrongPassphraseRefused(t *testing.T) {
	root := setup(t)
	if _, err := open(t, root, []byte("not the passphrase at all")); !errors.Is(err, ErrWrongCredential) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	// Control: the right one opens.
	if _, err := open(t, root, testPassphrase); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestSecondSetupRefused(t *testing.T) {
	root := setup(t)
	before, err := root.ReadPointer()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Setup(context.Background(), root, []byte("another passphrase here"), testNow); !errors.Is(err, ErrExists) {
		t.Fatalf("second setup: %v", err)
	}
	after, err := root.ReadPointer()
	if err != nil || after != before {
		t.Fatalf("pointer changed: %+v, %v", after, err)
	}
	// Control: the first vault still opens with its own passphrase.
	if _, err := open(t, root, testPassphrase); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestSetupRefusesWeakPassphrase(t *testing.T) {
	root := testRoot(t)
	if _, err := Setup(context.Background(), root, []byte("short"), testNow); err == nil {
		t.Fatal("a short passphrase was accepted")
	}
	if root.HasVault() {
		t.Fatal("a refused setup left a vault")
	}
}

func TestHugeArgon2GateRefusedBeforeWork(t *testing.T) {
	root := setup(t)
	p, err := root.ReadPointer()
	if err != nil {
		t.Fatal(err)
	}
	// Control: the real gate opens, after one Argon2id run.
	argonRuns.Store(0)
	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if argonRuns.Load() != 1 {
		t.Fatalf("control: %d Argon2id runs", argonRuns.Load())
	}

	b, err := os.ReadFile(root.GatePath(p.Current))
	if err != nil {
		t.Fatal(err)
	}
	from := []byte(`"memory_kib":` + strconv.Itoa(unlock.MinMemoryKiB) + `,`)
	to := []byte(`"memory_kib":` + strconv.Itoa(16<<20) + `,`)
	if bytes.Count(b, from) != 1 {
		t.Fatalf("gate has no single %s", from)
	}
	tampered := bytes.Replace(b, from, to, 1)
	if err := os.WriteFile(root.GatePath(p.Current), tampered, 0o600); err != nil { //nolint:gosec // a path under the test's own directory
		t.Fatal(err)
	}
	argonRuns.Store(0)
	if _, err := open(t, root, testPassphrase); !errors.Is(err, unlock.ErrArgon2Bounds) {
		t.Fatalf("16 GiB gate: %v", err)
	}
	if argonRuns.Load() != 0 {
		t.Fatalf("Argon2id ran %d times for a gate out of bounds", argonRuns.Load())
	}
}

func TestDatabaseArgon2MustEqualGate(t *testing.T) {
	root := setup(t)
	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	if _, err := s.DB().ExecContext(context.Background(),
		`UPDATE slots SET argon2_passes = argon2_passes + 1 WHERE kind = 'passphrase'`); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := open(t, root, testPassphrase); !errors.Is(err, ErrMismatch) {
		t.Fatalf("database parameters differ from the gate's: %v", err)
	}
}

func TestSetupCutShortLeavesNoVault(t *testing.T) {
	root := testRoot(t)
	restore := durable.SetHooks(durable.Hooks{Point: func(name string) error {
		if name == "pointer.written" {
			return durable.ErrCrash
		}
		return nil
	}})
	_, err := Setup(context.Background(), root, testPassphrase, testNow)
	restore()
	if !durable.IsCrash(err) {
		t.Fatalf("setup: %v", err)
	}
	if root.HasVault() {
		t.Fatal("a setup cut before the pointer left a vault")
	}
	if _, err := Open(context.Background(), root, Passphrase(testPassphrase), testNow); !errors.Is(err, vaultfs.ErrNoVault) {
		t.Fatalf("open after a cut setup: %v", err)
	}
	// Setup runs again and removes what the first one left.
	if _, err := Setup(context.Background(), root, testPassphrase, testNow); err != nil {
		t.Fatalf("second setup: %v", err)
	}
	gens, err := root.Generations()
	if err != nil || len(gens) != 1 {
		t.Fatalf("generations %v, %v", gens, err)
	}
	entries, err := os.ReadDir(root.VaultDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if durable.IsTemp(e.Name()) {
			t.Fatalf("temporary file left: %s", e.Name())
		}
	}
	if _, err := open(t, root, testPassphrase); err != nil {
		t.Fatalf("open: %v", err)
	}
}
