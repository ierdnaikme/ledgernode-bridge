package markers

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

func testRoot(t *testing.T) vaultfs.Root {
	t.Helper()
	dir := t.TempDir()
	r := vaultfs.Root{Data: filepath.Join(dir, "data"), Identity: filepath.Join(dir, "identity")}
	if err := r.MakeDirs(); err != nil {
		t.Fatal(err)
	}
	return r
}

// The wrong order, kept here only as the control: marker first, directory second.
func refusedMarkerFirst(root vaultfs.Root, conn, id wire.UUID) bool {
	_, err := os.Lstat(filepath.Join(root.RevokedDir(conn), id.String()))
	if !errors.Is(err, os.ErrNotExist) {
		return true
	}
	if betweenLooks != nil {
		betweenLooks()
	}
	return !HasDir(root, conn)
}

// On a new host the directory is missing; pair makes it with the old phone's marker in it while front
// looks. Whatever falls between the two looks, the old phone never gets an answer.
func TestDirectoryFirstOrder(t *testing.T) {
	for _, order := range []struct {
		name    string
		refused func(vaultfs.Root, wire.UUID, wire.UUID) bool
		wantIn  bool
	}{
		{"directory first", Refused, false},
		{"control: marker first", refusedMarkerFirst, true},
	} {
		root := testRoot(t)
		conn, old := wire.NewUUID(), wire.NewUUID()
		betweenLooks = func() {
			if err := MakeDir(root, conn, []wire.UUID{old}); err != nil {
				t.Fatal(err)
			}
		}
		in := !order.refused(root, conn, old)
		betweenLooks = nil
		if in != order.wantIn {
			t.Errorf("%s: let the revoked phone in = %v", order.name, in)
		}
		if !Refused(root, conn, old) {
			t.Errorf("%s: the marker does not hold afterwards", order.name)
		}
	}
}

func TestMarkerOnFullDiskFailsLoudly(t *testing.T) {
	root := testRoot(t)
	conn, phone := wire.NewUUID(), wire.NewUUID()
	if err := MakeDir(root, conn, nil); err != nil {
		t.Fatal(err)
	}
	restore := durable.SetHooks(durable.Hooks{Point: func(name string) error {
		if name == "marker.created" {
			return fmt.Errorf("write: %w", syscall.ENOSPC)
		}
		return nil
	}})
	err := Write(root, conn, phone)
	restore()
	if !durable.IsNoRoom(err) {
		t.Fatalf("a full disk did not fail the marker: %v", err)
	}
	if Refused(root, conn, phone) {
		t.Fatal("a marker that failed still shut the phone out")
	}
	// Control: with room the same write shuts it out.
	if err := Write(root, conn, phone); err != nil {
		t.Fatal(err)
	}
	if !Refused(root, conn, phone) {
		t.Fatal("control: the marker did not shut the phone out")
	}
}

func TestOtherInstallationCountsForNothing(t *testing.T) {
	root := testRoot(t)
	conn, other, phone := wire.NewUUID(), wire.NewUUID(), wire.NewUUID()
	if err := MakeDir(root, other, []wire.UUID{phone}); err != nil {
		t.Fatal(err)
	}
	if !Refused(root, conn, phone) {
		t.Fatal("another installation's directory stood in for this one's")
	}
	if err := MakeDir(root, conn, nil); err != nil {
		t.Fatal(err)
	}
	if Refused(root, conn, phone) {
		t.Fatal("another installation's marker shut this one's phone out")
	}
	// A file that is no marker shuts nobody out; a marker does.
	if err := os.WriteFile(filepath.Join(root.RevokedDir(conn), "notes.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if Refused(root, conn, phone) {
		t.Fatal("a stray file shut the phone out")
	}
	ids, err := List(root, conn)
	if err != nil || len(ids) != 0 {
		t.Fatalf("list: %v %v", ids, err)
	}
}

func TestMakeDirCrashLeavesNoDirectory(t *testing.T) {
	root := testRoot(t)
	conn, phone := wire.NewUUID(), wire.NewUUID()
	restore := durable.SetHooks(durable.Hooks{Point: func(name string) error {
		if name == "markers-dir.prepared" {
			return durable.ErrCrash
		}
		return nil
	}})
	_ = MakeDir(root, conn, []wire.UUID{phone})
	restore()
	if HasDir(root, conn) {
		t.Fatal("a crash before the rename left the directory without its markers")
	}
	if n, _ := durable.RemoveTemps("identity", root.Identity); n != 1 {
		t.Fatalf("cleanup removed %d prepared directories", n)
	}
}

func TestRevokePhone(t *testing.T) {
	root := testRoot(t)
	conn, recipient := wire.NewUUID(), wire.NewUUID()
	rootKey := make([]byte, 32)
	_, _ = rand.Read(rootKey)
	mk := func(kind unlock.Kind, r wire.UUID) gate.Slot {
		cred := make([]byte, 32)
		_, _ = rand.Read(cred)
		id := wire.NewUUID()
		s, _ := unlock.DeriveSlot(cred, conn, kind, id)
		w, _ := unlock.Wrap(rand.Reader, rootKey, s.Public, unlock.WrapperAAD(conn, r, kind, id, 1))
		out := gate.Slot{Kind: kind, ID: id, RecipientID: r, PublicKey: s.Public, Wrapper: w}
		if kind == unlock.KindPassphrase {
			a := unlock.NewArgon2(bytes.Repeat([]byte{1}, 16))
			out.Argon2 = &a
		}
		return out
	}
	dev := mk(unlock.KindDevice, recipient)
	g := &gate.Gate{ConnectorID: conn, Epoch: 1, Slots: []gate.Slot{mk(unlock.KindPassphrase, wire.UUID{}), dev},
		Pairing: &gate.Pairing{RecipientID: recipient, TokenSHA256: make([]byte, 32), SigningKey: dev.PublicKey, RecipientKeyID: make([]byte, 32)}}
	p := vaultfs.Pointer{Current: vaultfs.NewGeneration()}
	if err := os.Mkdir(root.GenerationDir(p.Current), vaultfs.DirMode); err != nil {
		t.Fatal(err)
	}
	// The test writes the gate itself: it stands in for the vault process here.
	if err := gate.Publish(root, p.Current, g); err != nil {
		t.Fatal(err)
	}
	if err := root.WritePointer(p); err != nil {
		t.Fatal(err)
	}
	if err := MakeDir(root, conn, nil); err != nil {
		t.Fatal(err)
	}
	if Refused(root, conn, recipient) {
		t.Fatal("control: the phone is out before the revoke")
	}
	got, err := RevokePhone(root)
	if err != nil || got != recipient {
		t.Fatalf("%v %v", got, err)
	}
	if !Refused(root, conn, recipient) {
		t.Fatal("revoke-phone left the phone in")
	}
}
