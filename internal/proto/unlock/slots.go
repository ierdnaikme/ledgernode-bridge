// Package unlock holds the vault's unlock constructions (spec/unlock.md): slots and their root
// wrappers, the storage key, Argon2id, the recovery code, passphrases, the challenge and the sealed
// sync request.
package unlock

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"io"

	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Domain strings inherited unchanged from ln-unseal version 1.
const (
	domainSlotSalt    = "LN-ROOT-SLOT-SALT-v1"
	domainSlotSeed    = "ln-root-slot-seed-v1"
	infoRootWrapper   = "ln-root-slot-wrapper-v1"
	domainWrapperAAD  = "LN-ROOT-WRAPPER-AAD-v1"
	domainStorageSalt = "LN-STATE-DB-SALT-v1"
	infoStorageKey    = "ln-state-db-v1"
)

// GateVersion is bound into every root wrapper. ln-connector's gates are version 1, so no wrapper of
// one can be taken for one of Bridge's.
const GateVersion = 2

// Kind is a slot kind.
type Kind string

// The three slot kinds.
const (
	KindDevice     Kind = "device"
	KindPassphrase Kind = "passphrase"
	KindRecovery   Kind = "recovery"
)

// Valid reports one of the three kinds.
func (k Kind) Valid() bool { return k == KindDevice || k == KindPassphrase || k == KindRecovery }

// Errors of slot work.
const (
	ErrSlotInput      wire.Name = "slot.invalid_input"
	ErrWrapperInvalid wire.Name = "slot.wrapper_invalid"
)

// RootSize is the root key's size.
const RootSize = 32

// Sizes of a root wrapper: the encapsulated key and the ciphertext of a 32-byte root.
const (
	WrapperEncSize = wire.EncapsulatedKeySize
	WrapperCTSize  = RootSize + wire.AEADOverhead
)

// Slot is a derived slot key pair.
type Slot struct {
	Kind    Kind
	ID      wire.UUID
	Public  []byte // 65 bytes
	private []byte // 32 bytes
}

// Wipe forgets the slot's private key.
func (s *Slot) Wipe() { wire.Wipe(s.private) }

// DeriveSlot turns a 32-byte credential into a slot key pair (spec/unlock.md, section 2). A zero
// credential, a zero UUID and an unknown kind are refused before any derivation.
func DeriveSlot(credential []byte, connectorID wire.UUID, kind Kind, slotID wire.UUID) (*Slot, error) {
	if len(credential) != 32 || wire.IsZero(credential) || connectorID.IsZero() || slotID.IsZero() || !kind.Valid() {
		return nil, ErrSlotInput
	}
	salt := wire.SHA256(append([]byte(domainSlotSalt), connectorID[:]...))
	info := wire.Frame([]byte(domainSlotSeed))
	info = append(info, wire.Frame([]byte(kind))...)
	info = append(info, wire.Frame(slotID[:])...)
	seed, err := hkdf.Key(sha256.New, credential, salt, string(info), 32)
	if err != nil {
		return nil, err
	}
	defer wire.Wipe(seed)
	pub, priv := wire.DeriveP256(seed)
	return &Slot{Kind: kind, ID: slotID, Public: pub, private: priv}, nil
}

// WrapperAAD binds a root wrapper to the gate version, installation, recipient (device slots only),
// kind, slot and storage-key epoch (spec/unlock.md, section 4).
func WrapperAAD(connectorID, recipientID wire.UUID, kind Kind, slotID wire.UUID, epoch uint64) []byte {
	var recipient []byte
	if kind == KindDevice {
		recipient = recipientID[:]
	}
	out := wire.Frame([]byte(domainWrapperAAD))
	out = append(out, wire.Frame(binary.BigEndian.AppendUint32(nil, GateVersion))...)
	out = append(out, wire.Frame(connectorID[:])...)
	out = append(out, wire.Frame(recipient)...)
	out = append(out, wire.Frame([]byte(kind))...)
	out = append(out, wire.Frame(slotID[:])...)
	return append(out, wire.Frame(binary.BigEndian.AppendUint64(nil, epoch))...)
}

// Wrapper is one slot's HPKE wrapper of the root.
type Wrapper struct {
	Enc []byte // 65 bytes
	CT  []byte // 48 bytes
}

// Wrap seals the root to a slot's public key. It needs no secret but the root.
func Wrap(rnd io.Reader, root, slotPublic, aad []byte) (Wrapper, error) {
	if len(root) != RootSize || !wire.ValidP256Bytes(slotPublic) {
		return Wrapper{}, ErrSlotInput
	}
	enc, ct, err := wire.Seal(rnd, slotPublic, infoRootWrapper, aad, root)
	if err != nil {
		return Wrapper{}, err
	}
	return Wrapper{Enc: enc, CT: ct}, nil
}

// OpenRoot opens a wrapper with the slot's private key. Both lengths are checked first.
func (s *Slot) OpenRoot(w Wrapper, aad []byte) ([]byte, error) {
	if len(w.Enc) != WrapperEncSize || len(w.CT) != WrapperCTSize {
		return nil, ErrWrapperInvalid
	}
	root, err := wire.Open(s.private, infoRootWrapper, aad, w.Enc, w.CT)
	if err != nil || len(root) != RootSize {
		return nil, ErrWrapperInvalid
	}
	return root, nil
}

// StorageKey derives the SQLCipher key of one storage-key epoch from the root.
func StorageKey(root []byte, connectorID wire.UUID, epoch uint64) [32]byte {
	salt := wire.SHA256(append([]byte(domainStorageSalt), connectorID[:]...))
	info := append(wire.Frame([]byte(infoStorageKey)), wire.Frame(binary.BigEndian.AppendUint64(nil, epoch))...)
	k, err := hkdf.Key(sha256.New, root, salt, string(info), 32)
	if err != nil {
		panic(err) // only for an output length HKDF cannot give
	}
	var out [32]byte
	copy(out[:], k)
	wire.Wipe(k)
	return out
}
