// Package gatetest makes an installation on disk as front and the challenge route see it: a gate with
// one paired phone, its token and signing key, and the markers' directory. It has no database: the
// code under test never opens one. Tests only.
package gatetest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Installation is a vault on disk with one paired phone.
type Installation struct {
	T       testing.TB
	Root    vaultfs.Root
	Signing *ecdsa.PrivateKey

	mu    sync.Mutex
	gate  *gate.Gate
	gen   vaultfs.Generation
	token string
}

func slot(t testing.TB, conn wire.UUID, kind unlock.Kind, recipient wire.UUID, root []byte) gate.Slot {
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
	out := gate.Slot{Kind: kind, ID: id, RecipientID: recipient, PublicKey: s.Public, Wrapper: w}
	if kind == unlock.KindPassphrase {
		a := unlock.NewArgon2(bytes.Repeat([]byte{3}, 16))
		out.Argon2 = &a
	}
	return out
}

// Fixed names an installation's ids and the phone's signing key, as test vectors fix them. Zero
// values are made at random.
type Fixed struct {
	ConnectorID, RecipientID wire.UUID
	Signing                  *ecdsa.PrivateKey
}

// New makes an installation in a new temporary directory.
func New(t testing.TB) *Installation { return NewWith(t, Fixed{}) }

// NewWith makes an installation with fixed ids or signing key.
func NewWith(t testing.TB, f Fixed) *Installation {
	t.Helper()
	dir := t.TempDir()
	in := &Installation{T: t, Root: vaultfs.Root{Data: filepath.Join(dir, "data"), Identity: filepath.Join(dir, "identity")}}
	if err := in.Root.MakeDirs(); err != nil {
		t.Fatal(err)
	}
	conn, recipient := f.ConnectorID, f.RecipientID
	if conn.IsZero() {
		conn = wire.NewUUID()
	}
	if recipient.IsZero() {
		recipient = wire.NewUUID()
	}
	rootKey := make([]byte, 32)
	_, _ = rand.Read(rootKey)
	k := f.Signing
	if k == nil {
		var err error
		if k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	pub, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	in.Signing = k
	in.gate = &gate.Gate{ConnectorID: conn, Epoch: 1,
		Slots:   []gate.Slot{slot(t, conn, unlock.KindPassphrase, wire.UUID{}, rootKey), slot(t, conn, unlock.KindDevice, recipient, rootKey)},
		Pairing: &gate.Pairing{RecipientID: recipient, SigningKey: pub, RecipientKeyID: wire.SHA256([]byte("recipient key"))},
	}
	in.NewToken()
	in.Flip()
	if err := markers.MakeDir(in.Root, conn, nil); err != nil {
		t.Fatal(err)
	}
	return in
}

// Gate is a copy of the current gate.
func (in *Installation) Gate() gate.Gate {
	in.mu.Lock()
	defer in.mu.Unlock()
	return *in.gate
}

// Generation is the current generation.
func (in *Installation) Generation() vaultfs.Generation {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.gen
}

// Token is the phone's current token.
func (in *Installation) Token() string {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.token
}

// ConnectorID and RecipientID name the installation and its phone.
func (in *Installation) ConnectorID() wire.UUID { return in.Gate().ConnectorID }

// RecipientID is the paired phone's id.
func (in *Installation) RecipientID() wire.UUID { return in.Gate().Pairing.RecipientID }

// NewToken gives the phone a new token, as pairing again would; it takes effect at the next Flip or
// Republish.
func (in *Installation) NewToken() {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	in.mu.Lock()
	defer in.mu.Unlock()
	in.token = wire.B64(raw)
	p := *in.gate.Pairing
	p.TokenSHA256 = wire.SHA256(raw)
	g := *in.gate
	g.Pairing = &p
	in.gate = &g
}

// Rotate raises the epoch; it takes effect at the next Flip.
func (in *Installation) Rotate() {
	in.mu.Lock()
	defer in.mu.Unlock()
	g := *in.gate
	g.Epoch++
	in.gate = &g
}

// Flip writes the gate into a new generation, flips the pointer to it and deletes the old one, as a
// rotation does.
func (in *Installation) Flip() {
	in.T.Helper()
	in.mu.Lock()
	defer in.mu.Unlock()
	gen := vaultfs.NewGeneration()
	if err := os.Mkdir(in.Root.GenerationDir(gen), vaultfs.DirMode); err != nil {
		in.T.Fatal(err)
	}
	if err := gate.Publish(in.Root, gen, in.gate); err != nil {
		in.T.Fatal(err)
	}
	if err := in.Root.WritePointer(vaultfs.Pointer{Current: gen}); err != nil {
		in.T.Fatal(err)
	}
	if in.gen != "" {
		if err := os.RemoveAll(in.Root.GenerationDir(in.gen)); err != nil {
			in.T.Fatal(err)
		}
	}
	in.gen = gen
}

// Republish writes the gate again in the current generation, as the repair at open does.
func (in *Installation) Republish() {
	in.T.Helper()
	in.mu.Lock()
	defer in.mu.Unlock()
	if err := gate.Publish(in.Root, in.gen, in.gate); err != nil {
		in.T.Fatal(err)
	}
}

// Revoke writes the phone's revoke marker.
func (in *Installation) Revoke() {
	in.T.Helper()
	if err := markers.Write(in.Root, in.ConnectorID(), in.RecipientID()); err != nil {
		in.T.Fatal(err)
	}
}

// Sign makes the phone's signature (spec/conventions.md, section 6), in the high-S form when asked.
func (in *Installation) Sign(op, idem string, body []byte, highS bool) string {
	msg := wire.PhoneMessage(op, in.ConnectorID().String(), in.RecipientID().String(), idem, body)
	h := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, in.Signing, h[:])
	if err != nil {
		in.T.Fatal(err)
	}
	n := elliptic.P256().Params().N
	half := new(big.Int).Rsh(n, 1)
	if (s.Cmp(half) > 0) != highS {
		s.Sub(n, s)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return wire.B64(sig)
}
