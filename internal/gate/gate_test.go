package gate

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

func slot(t *testing.T, conn wire.UUID, kind unlock.Kind, recipient wire.UUID, root []byte) Slot {
	t.Helper()
	cred := make([]byte, 32)
	_, _ = rand.Read(cred)
	id := wire.NewUUID()
	s, err := unlock.DeriveSlot(cred, conn, kind, id)
	if err != nil {
		t.Fatal(err)
	}
	w, err := unlock.Wrap(rand.Reader, root, s.Public, unlock.WrapperAAD(conn, recipient, kind, id, 1))
	if err != nil {
		t.Fatal(err)
	}
	out := Slot{Kind: kind, ID: id, RecipientID: recipient, PublicKey: s.Public, Wrapper: w}
	if kind == unlock.KindPassphrase {
		a := unlock.NewArgon2(bytes.Repeat([]byte{3}, 16))
		out.Argon2 = &a
	}
	return out
}

func testGate(t *testing.T) *Gate {
	t.Helper()
	conn, recipient := wire.NewUUID(), wire.NewUUID()
	root := make([]byte, 32)
	_, _ = rand.Read(root)
	dev := slot(t, conn, unlock.KindDevice, recipient, root)
	return &Gate{
		ConnectorID: conn, Epoch: 1,
		Slots:   []Slot{slot(t, conn, unlock.KindPassphrase, wire.UUID{}, root), dev, slot(t, conn, unlock.KindRecovery, wire.UUID{}, root)},
		Pairing: &Pairing{RecipientID: recipient, TokenSHA256: wire.SHA256([]byte("token")), SigningKey: dev.PublicKey, RecipientKeyID: wire.SHA256([]byte("k"))},
	}
}

func testRoot(t *testing.T) vaultfs.Root {
	t.Helper()
	dir := t.TempDir()
	r := vaultfs.Root{Data: filepath.Join(dir, "data"), Identity: filepath.Join(dir, "identity")}
	if err := r.MakeDirs(); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRoundTrip(t *testing.T) {
	g := testGate(t)
	g.RotationOwed, g.RowsLeftOut = true, true
	g.Epoch = 1<<64 - 1
	b, err := g.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := back.Encode()
	if !bytes.Equal(b, again) {
		t.Fatal("written back differently")
	}
}

func TestRules(t *testing.T) {
	if err := testGate(t).Check(); err != nil {
		t.Fatalf("control: %v", err)
	}
	cases := map[string]func(g *Gate){
		"no passphrase slot":      func(g *Gate) { g.Slots = g.Slots[1:] },
		"two passphrase slots":    func(g *Gate) { s := g.Slots[0]; s.ID = wire.NewUUID(); g.Slots = append(g.Slots, s) },
		"two recovery slots":      func(g *Gate) { s := g.Slots[2]; s.ID = wire.NewUUID(); g.Slots = append(g.Slots, s) },
		"pairing without a slot":  func(g *Gate) { g.Slots = append(g.Slots[:1], g.Slots[2]) },
		"slot without a pairing":  func(g *Gate) { g.Pairing = nil },
		"another recipient":       func(g *Gate) { g.Pairing.RecipientID = wire.NewUUID() },
		"short wrapper":           func(g *Gate) { g.Slots[0].Wrapper.CT = g.Slots[0].Wrapper.CT[:47] },
		"argon2 on a device slot": func(g *Gate) { g.Slots[1].Argon2 = g.Slots[0].Argon2 },
	}
	for name, f := range cases {
		g := testGate(t)
		f(g)
		if err := g.Check(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// Parameters changed to 16 GiB in the file are refused when it is read, before anything runs.
func TestOutOfBoundsArgon2Refused(t *testing.T) {
	b, err := testGate(t).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(b); err != nil {
		t.Fatalf("control: %v", err)
	}
	for _, change := range []string{`"memory_kib":16777216`, `"memory_kib":4096`, `"memory_kib":4294967296`} {
		bad := bytes.Replace(b, []byte(`"memory_kib":262144`), []byte(change), 1)
		if _, err := Decode(bad); !errors.Is(err, unlock.ErrArgon2Bounds) {
			t.Errorf("%s: %v", change, err)
		}
	}
	if bad := bytes.Replace(b, []byte(`"passes":3`), []byte(`"passes":17`), 1); !errors.Is(func() error { _, e := Decode(bad); return e }(), unlock.ErrArgon2Bounds) {
		t.Error("17 passes accepted")
	}
}

// A flip between front's two reads never refuses a pairing that stays.
func TestFlipBetweenReads(t *testing.T) {
	root := testRoot(t)
	g := testGate(t)
	old := vaultfs.Pointer{Current: vaultfs.NewGeneration()}
	if err := os.Mkdir(root.GenerationDir(old.Current), vaultfs.DirMode); err != nil {
		t.Fatal(err)
	}
	if err := Publish(root, old.Current, g); err != nil {
		t.Fatal(err)
	}
	if err := root.WritePointer(old); err != nil {
		t.Fatal(err)
	}
	next := vaultfs.Pointer{Current: vaultfs.NewGeneration()}
	betweenReads = func() {
		// A rotation finishes here: a new generation, the flip, the old one deleted.
		ng := *g
		ng.Epoch++
		if err := os.Mkdir(root.GenerationDir(next.Current), vaultfs.DirMode); err != nil {
			t.Fatal(err)
		}
		if err := Publish(root, next.Current, &ng); err != nil {
			t.Fatal(err)
		}
		if err := root.WritePointer(next); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(root.GenerationDir(old.Current)); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { betweenReads = nil }()
	got, p, err := Current(root)
	if err != nil {
		t.Fatalf("a flip between the reads refused the gate: %v", err)
	}
	if p.Current != next.Current || got.Epoch != g.Epoch+1 || got.Pairing.RecipientID != g.Pairing.RecipientID {
		t.Fatal("did not read the new gate")
	}
	// Control: one read of the pointer the flip made stale finds no gate.
	if _, err := ReadFile(root, old.Current); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("control: the old gate is still there: %v", err)
	}
}

// Only the vault process writes the gate: no production package but internal/vault calls Publish.
func TestOnlyTheVaultPublishes(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	repo := filepath.Join(filepath.Dir(file), "..", "..")
	err := filepath.WalkDir(repo, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "docs" || d.Name() == ".git" || d.Name() == "third_party") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(repo, path)
		// internal/gatetest builds installations for tests; depguard keeps it out of the program.
		for _, allowed := range []string{"vault", "gate", "gatetest"} {
			if strings.HasPrefix(rel, filepath.Join("internal", allowed)+string(filepath.Separator)) {
				return nil
			}
		}
		b, err := os.ReadFile(path) //nolint:gosec // files of this repository
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte("gate.Publish(")) {
			t.Errorf("%s writes the gate", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
