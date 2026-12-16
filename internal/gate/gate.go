// Package gate is front's only index while the vault is closed (spec/storage.md, section 2). Only
// the vault process writes it, and the database wins over it whenever the two differ.
//
// The spec fixes what the gate holds, not its encoding; Bridge stores it as canonical JSON with a
// format member.
package gate

import (
	"errors"
	"fmt"
	"os"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Format is the gate file's format version.
const Format = 1

// MaxSize caps a gate file before it is parsed.
const MaxSize = 32 << 10

// ErrInvalid reports a gate that breaks its format or a rule.
var ErrInvalid = errors.New("gate: not valid")

// Slot is one slot as the gate lists it.
type Slot struct {
	Kind        unlock.Kind
	ID          wire.UUID
	RecipientID wire.UUID // device slots only
	PublicKey   []byte    // 65 bytes
	Wrapper     unlock.Wrapper
	Argon2      *unlock.Argon2 // passphrase slots only
}

// Pairing is what front needs to check a phone's token and signature.
type Pairing struct {
	RecipientID    wire.UUID
	TokenSHA256    []byte // 32 bytes
	SigningKey     []byte // P-256, 65 bytes
	RecipientKeyID []byte // 32 bytes
}

// Gate is one generation's gate.
type Gate struct {
	ConnectorID  wire.UUID
	Epoch        uint64
	Slots        []Slot
	Pairing      *Pairing
	RotationOwed bool
	BuildsPaused bool
	RowsLeftOut  bool
}

// SlotOf returns the slot of a kind, or nil.
func (g *Gate) SlotOf(kind unlock.Kind) *Slot {
	for i := range g.Slots {
		if g.Slots[i].Kind == kind {
			return &g.Slots[i]
		}
	}
	return nil
}

// Check enforces the rules: one passphrase slot with parameters in bounds, at most one recovery slot,
// at most one device slot and it belongs to the pairing, and a pairing exactly when a device slot is
// listed.
func (g *Gate) Check() error {
	if g.ConnectorID.IsZero() {
		return ErrInvalid
	}
	counts := map[unlock.Kind]int{}
	ids := map[wire.UUID]bool{}
	for _, s := range g.Slots {
		counts[s.Kind]++
		if !s.Kind.Valid() || s.ID.IsZero() || ids[s.ID] || !wire.ValidP256Bytes(s.PublicKey) ||
			len(s.Wrapper.Enc) != unlock.WrapperEncSize || len(s.Wrapper.CT) != unlock.WrapperCTSize {
			return ErrInvalid
		}
		ids[s.ID] = true
		if (s.Kind == unlock.KindPassphrase) != (s.Argon2 != nil) {
			return ErrInvalid
		}
		if s.Argon2 != nil && !s.Argon2.InBounds() {
			return unlock.ErrArgon2Bounds
		}
		if (s.Kind == unlock.KindDevice) == s.RecipientID.IsZero() {
			return ErrInvalid
		}
	}
	if counts[unlock.KindPassphrase] != 1 || counts[unlock.KindRecovery] > 1 || counts[unlock.KindDevice] > 1 {
		return ErrInvalid
	}
	dev := g.SlotOf(unlock.KindDevice)
	if (dev == nil) != (g.Pairing == nil) {
		return ErrInvalid
	}
	if p := g.Pairing; p != nil {
		if p.RecipientID != dev.RecipientID || len(p.TokenSHA256) != 32 || len(p.RecipientKeyID) != 32 || !wire.ValidP256Bytes(p.SigningKey) {
			return ErrInvalid
		}
	}
	return nil
}

// Encode writes the gate's canonical form after checking it.
func (g *Gate) Encode() ([]byte, error) {
	if err := g.Check(); err != nil {
		return nil, err
	}
	slots := make([]any, 0, len(g.Slots))
	for _, s := range g.Slots {
		var recipient, argon any
		if !s.RecipientID.IsZero() {
			recipient = s.RecipientID.String()
		}
		if s.Argon2 != nil {
			argon = wire.Object{
				"memory_kib": uint64(s.Argon2.MemoryKiB), "parallelism": uint64(s.Argon2.Parallelism),
				"passes": uint64(s.Argon2.Passes), "salt": wire.B64(s.Argon2.Salt),
			}
		}
		slots = append(slots, wire.Object{
			"argon2id": argon, "kind": string(s.Kind), "public_key": wire.B64(s.PublicKey), "recipient_id": recipient,
			"slot_id": s.ID.String(), "wrapper": wire.Object{"ciphertext": wire.B64(s.Wrapper.CT), "encapsulated_key": wire.B64(s.Wrapper.Enc)},
		})
	}
	var pairing any
	if p := g.Pairing; p != nil {
		pairing = wire.Object{
			"recipient_id": p.RecipientID.String(), "recipient_key_id": wire.B64(p.RecipientKeyID),
			"signing_public_key": wire.B64(p.SigningKey), "token_sha256": wire.B64(p.TokenSHA256),
		}
	}
	return wire.Marshal(wire.Object{
		"builds_paused": g.BuildsPaused, "connector_id": g.ConnectorID.String(), "format": Format,
		"gate_version": unlock.GateVersion, "pairing": pairing, "rotation_owed": g.RotationOwed,
		"rows_left_out": g.RowsLeftOut, "slots": slots, "storage_key_epoch": g.Epoch,
	})
}

// Decode reads and checks a gate. Argon2id parameters out of bounds are refused here, before any
// use.
func Decode(b []byte) (*Gate, error) {
	o, err := wire.Parse(b, MaxSize)
	if err != nil || !o.Exact("builds_paused", "connector_id", "format", "gate_version", "pairing", "rotation_owed", "rows_left_out", "slots", "storage_key_epoch") {
		return nil, ErrInvalid
	}
	bad := false
	str := func(o wire.Object, k string) string {
		s, ok := o.Str(k)
		bad = bad || !ok
		return s
	}
	flag := func(k string) bool {
		v, ok := o[k].(bool)
		bad = bad || !ok
		return v
	}
	uuid := func(o wire.Object, k string) wire.UUID {
		u, err := wire.ParseUUID(str(o, k))
		bad = bad || err != nil
		return u
	}
	bin := func(o wire.Object, k string, n int) []byte {
		v, err := wire.UnB64(str(o, k), n)
		bad = bad || err != nil
		return v
	}
	format, okF := o.Int("format")
	version, okV := o.Int("gate_version")
	g := &Gate{ConnectorID: uuid(o, "connector_id"), RotationOwed: flag("rotation_owed"), BuildsPaused: flag("builds_paused"), RowsLeftOut: flag("rows_left_out")}
	epoch, okE := o.U64("storage_key_epoch")
	g.Epoch = epoch
	if !okF || format != Format || !okV || version != unlock.GateVersion || !okE {
		return nil, ErrInvalid
	}
	list, ok := o.Arr("slots")
	if !ok {
		return nil, ErrInvalid
	}
	for _, e := range list {
		so, ok := e.(wire.Object)
		if !ok || !so.Exact("argon2id", "kind", "public_key", "recipient_id", "slot_id", "wrapper") {
			return nil, ErrInvalid
		}
		s := Slot{Kind: unlock.Kind(str(so, "kind")), ID: uuid(so, "slot_id"), PublicKey: bin(so, "public_key", 65)}
		if !so.IsNull("recipient_id") {
			s.RecipientID = uuid(so, "recipient_id")
		}
		w, ok := so.Obj("wrapper")
		if !ok || !w.Exact("ciphertext", "encapsulated_key") {
			return nil, ErrInvalid
		}
		s.Wrapper = unlock.Wrapper{Enc: bin(w, "encapsulated_key", unlock.WrapperEncSize), CT: bin(w, "ciphertext", unlock.WrapperCTSize)}
		if !so.IsNull("argon2id") {
			a, ok := so.Obj("argon2id")
			if !ok || !a.Exact("memory_kib", "parallelism", "passes", "salt") {
				return nil, ErrInvalid
			}
			m, ok1 := a.Int("memory_kib")
			p, ok2 := a.Int("parallelism")
			n, ok3 := a.Int("passes")
			salt, err := wire.UnB64Any(str(a, "salt"))
			if !ok1 || !ok2 || !ok3 || err != nil || m > 1<<32-1 || p > 255 || n > 1<<32-1 {
				return nil, unlock.ErrArgon2Bounds
			}
			s.Argon2 = &unlock.Argon2{MemoryKiB: uint32(m), Parallelism: uint8(p), Passes: uint32(n), Salt: salt}
		}
		g.Slots = append(g.Slots, s)
	}
	if !o.IsNull("pairing") {
		po, ok := o.Obj("pairing")
		if !ok || !po.Exact("recipient_id", "recipient_key_id", "signing_public_key", "token_sha256") {
			return nil, ErrInvalid
		}
		g.Pairing = &Pairing{
			RecipientID: uuid(po, "recipient_id"), RecipientKeyID: bin(po, "recipient_key_id", 32),
			SigningKey: bin(po, "signing_public_key", 65), TokenSHA256: bin(po, "token_sha256", 32),
		}
	}
	if bad {
		return nil, ErrInvalid
	}
	if err := g.Check(); err != nil {
		return nil, err
	}
	return g, nil
}

// Publish writes a generation's gate durably. Only the vault process calls it (internal/vault).
func Publish(root vaultfs.Root, gen vaultfs.Generation, g *Gate) error {
	b, err := g.Encode()
	if err != nil {
		return err
	}
	return durable.WriteFile("gate", root.GatePath(gen), b, vaultfs.FileMode)
}

// ReadFile reads and checks one generation's gate.
func ReadFile(root vaultfs.Root, gen vaultfs.Generation) (*Gate, error) {
	b, err := os.ReadFile(root.GatePath(gen))
	if err != nil {
		return nil, err
	}
	return Decode(b)
}

// betweenReads runs between front's read of the pointer and its read of the gate; tests set it to
// make a flip fall there.
var betweenReads func()

// Current is front's read: the pointer, then the gate it names; when that gate is gone, because a
// flip fell between the two reads, the pointer and the gate once more.
func Current(root vaultfs.Root) (*Gate, vaultfs.Pointer, error) {
	for attempt := 0; ; attempt++ {
		p, err := root.ReadPointer()
		if err != nil {
			return nil, vaultfs.Pointer{}, err
		}
		if betweenReads != nil && attempt == 0 {
			betweenReads()
		}
		g, err := ReadFile(root, p.Current)
		if err == nil {
			return g, p, nil
		}
		if !errors.Is(err, os.ErrNotExist) || attempt > 0 {
			return nil, p, fmt.Errorf("read the gate: %w", err)
		}
	}
}
