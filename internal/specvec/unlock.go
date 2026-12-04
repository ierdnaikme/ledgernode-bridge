package specvec

import (
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"strings"

	"github.com/cloudflare/circl/hpke"
	"golang.org/x/crypto/argon2"
)

// Inherited from ln-unseal version 1, unchanged.
const (
	DomainSlotSalt    = "LN-ROOT-SLOT-SALT-v1"
	DomainSlotSeed    = "ln-root-slot-seed-v1"
	InfoRootWrapper   = "ln-root-slot-wrapper-v1"
	DomainWrapperAAD  = "LN-ROOT-WRAPPER-AAD-v1"
	DomainStorageSalt = "LN-STATE-DB-SALT-v1"
	InfoStorageKey    = "ln-state-db-v1"
)

// GateVersion is bound into every root wrapper. Bridge's first gate is version 2, so a wrapper can
// never be taken for one of ln-connector's, whose gate is version 1.
const GateVersion = 2

// Slot kinds.
const (
	KindDevice     = "device"
	KindPassphrase = "passphrase"
	KindRecovery   = "recovery"
)

// Argon2id parameters of a passphrase slot.
type Argon2Params struct {
	MemoryKiB   uint32
	Passes      uint32
	Parallelism uint8
}

// DefaultArgon2 is what Bridge writes for a new passphrase slot.
var DefaultArgon2 = Argon2Params{MemoryKiB: 256 << 10, Passes: 3, Parallelism: 1}

// Bounds a reader checks before it runs Argon2id with parameters read from a gate.
const (
	Argon2MinMemoryKiB = 8 << 10
	Argon2MaxMemoryKiB = 1 << 20
	Argon2MinPasses    = 1
	Argon2MaxPasses    = 16
	Argon2MaxThreads   = 4
	Argon2SaltBytes    = 16
)

var (
	ErrArgon2Bounds = errors.New("slot.argon2_out_of_bounds")
	ErrSlotInput    = errors.New("slot.invalid_input")
)

// ValidArgon2 checks the bounds.
func ValidArgon2(p Argon2Params) bool {
	return p.MemoryKiB >= Argon2MinMemoryKiB && p.MemoryKiB <= Argon2MaxMemoryKiB &&
		p.Passes >= Argon2MinPasses && p.Passes <= Argon2MaxPasses &&
		p.Parallelism >= 1 && p.Parallelism <= Argon2MaxThreads
}

// PassphraseCredential is Argon2id(passphrase, salt) with 32 bytes of output.
func PassphraseCredential(passphrase []byte, salt []byte, p Argon2Params) ([]byte, error) {
	if !ValidArgon2(p) {
		return nil, ErrArgon2Bounds
	}
	if len(salt) != Argon2SaltBytes {
		return nil, ErrSlotInput
	}
	return argon2.IDKey(passphrase, salt, p.Passes, p.MemoryKiB, p.Parallelism, 32), nil
}

// SlotSalt is SHA-256(DomainSlotSalt || raw connector UUID).
func SlotSalt(connectorID string) []byte {
	return SHA256(append([]byte(DomainSlotSalt), RawUUID(connectorID)...))
}

// SlotInfo is frame(DomainSlotSeed) || frame(kind) || frame(raw slot UUID).
func SlotInfo(kind, slotID string) []byte {
	out := Frame([]byte(DomainSlotSeed))
	out = append(out, Frame([]byte(kind))...)
	return append(out, Frame(RawUUID(slotID))...)
}

// Slot is a derived unlock slot.
type Slot struct {
	Salt, Info, Seed []byte
	Public, Private  []byte
}

// DeriveSlot turns a 32-byte credential into the slot's key pair.
func DeriveSlot(credential []byte, connectorID, kind, slotID string) (Slot, error) {
	if len(credential) != 32 || allZero(credential) || !ValidUUID(connectorID) || !ValidUUID(slotID) {
		return Slot{}, ErrSlotInput
	}
	if kind != KindDevice && kind != KindPassphrase && kind != KindRecovery {
		return Slot{}, ErrSlotInput
	}
	salt := SlotSalt(connectorID)
	info := SlotInfo(kind, slotID)
	seed, err := hkdf.Key(sha256.New, credential, salt, string(info), 32)
	if err != nil {
		return Slot{}, err
	}
	pub, priv := hpke.KEM_P256_HKDF_SHA256.Scheme().DeriveKeyPair(seed)
	pb, _ := pub.MarshalBinary()
	sb, _ := priv.MarshalBinary()
	return Slot{Salt: salt, Info: info, Seed: seed, Public: pb, Private: sb}, nil
}

// WrapperAAD binds the wrapper to its gate version, installation, recipient, kind, slot and epoch.
// The recipient identity is the raw recipient UUID for a device slot and empty for the other kinds.
func WrapperAAD(connectorID, recipientID, kind, slotID string, epoch uint64) []byte {
	var rid []byte
	if kind == KindDevice {
		rid = RawUUID(recipientID)
	}
	out := Frame([]byte(DomainWrapperAAD))
	out = append(out, Frame(binary.BigEndian.AppendUint32(nil, GateVersion))...)
	out = append(out, Frame(RawUUID(connectorID))...)
	out = append(out, Frame(rid)...)
	out = append(out, Frame([]byte(kind))...)
	out = append(out, Frame(RawUUID(slotID))...)
	return append(out, Frame(binary.BigEndian.AppendUint64(nil, epoch))...)
}

var suite = hpke.NewSuite(hpke.KEM_P256_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES256GCM)

// Seal is HPKE Base mode with the one suite every Bridge construction uses.
func Seal(rnd io.Reader, recipient65 []byte, info string, aad, plaintext []byte) (enc, ct []byte) {
	pub, err := hpke.KEM_P256_HKDF_SHA256.Scheme().UnmarshalBinaryPublicKey(recipient65)
	if err != nil {
		panic(err)
	}
	s, err := suite.NewSender(pub, []byte(info))
	if err != nil {
		panic(err)
	}
	enc, sealer, err := s.Setup(rnd)
	if err != nil {
		panic(err)
	}
	ct, err = sealer.Seal(plaintext, aad)
	if err != nil {
		panic(err)
	}
	return enc, ct
}

// Open is the receiving side of Seal.
func Open(priv32 []byte, info string, aad, enc, ct []byte) ([]byte, bool) {
	k, err := hpke.KEM_P256_HKDF_SHA256.Scheme().UnmarshalBinaryPrivateKey(priv32)
	if err != nil {
		return nil, false
	}
	r, err := suite.NewReceiver(k, []byte(info))
	if err != nil {
		return nil, false
	}
	o, err := r.Setup(enc)
	if err != nil {
		return nil, false
	}
	p, err := o.Open(ct, aad)
	return p, err == nil
}

// StorageKey derives the SQLCipher key of one storage-key epoch from the root.
func StorageKey(root []byte, connectorID string, epoch uint64) []byte {
	salt := SHA256(append([]byte(DomainStorageSalt), RawUUID(connectorID)...))
	info := append(Frame([]byte(InfoStorageKey)), Frame(binary.BigEndian.AppendUint64(nil, epoch))...)
	k, err := hkdf.Key(sha256.New, root, salt, string(info), 32)
	if err != nil {
		panic(err)
	}
	return k
}

// ---- printed codes: the recovery code and the generated passphrase

// Alphabet is Crockford's base32 in lower case: no i, l, o or u.
const Alphabet = "0123456789abcdefghjkmnpqrstvwxyz"

// RecoveryPrefix starts every recovery code.
const RecoveryPrefix = "lnbrc1"

var (
	ErrRecoveryMalformed = errors.New("recovery.malformed")
	ErrRecoveryChecksum  = errors.New("recovery.checksum")
	ErrRecoveryZero      = errors.New("recovery.zero_key")
)

func base32Symbols(b []byte, n int) string {
	var out strings.Builder
	var acc uint64
	bits := 0
	i := 0
	for out.Len() < n {
		if bits < 5 {
			acc <<= 8
			if i < len(b) {
				acc |= uint64(b[i])
			}
			i++
			bits += 8
		}
		out.WriteByte(Alphabet[(acc>>(bits-5))&31])
		bits -= 5
	}
	return out.String()
}

func group(s string, n int) string {
	var parts []string
	for len(s) > n {
		parts = append(parts, s[:n])
		s = s[n:]
	}
	return strings.Join(append(parts, s), "-")
}

// RecoveryCheck is the first 20 bits of SHA-256(DomainRecovery || key), as four symbols.
func RecoveryCheck(key []byte) string {
	return base32Symbols(SHA256(append([]byte(DomainRecovery), key...)), 4)
}

// RecoveryText is "lnbrc1-" then 56 symbols in groups of four: 52 for the key (the last one carries
// one key bit and four zero bits), then four of checksum.
func RecoveryText(key []byte) string {
	return RecoveryPrefix + "-" + group(base32Symbols(key, 52)+RecoveryCheck(key), 4)
}

// ParseRecovery is forgiving about how the code was typed and strict about what it says: case, spaces
// and hyphens don't matter, and o, i and l are read as 0, 1 and 1 after the prefix.
func ParseRecovery(text string) ([]byte, error) {
	s := strings.ToLower(text)
	s = strings.NewReplacer(" ", "", "-", "", "\t", "").Replace(s)
	rest, ok := strings.CutPrefix(s, RecoveryPrefix)
	if !ok || len(rest) != 56 {
		return nil, ErrRecoveryMalformed
	}
	rest = strings.NewReplacer("o", "0", "i", "1", "l", "1").Replace(rest)
	vals := make([]byte, 56)
	for i := 0; i < 56; i++ {
		j := strings.IndexByte(Alphabet, rest[i])
		if j < 0 {
			return nil, ErrRecoveryMalformed
		}
		vals[i] = byte(j) //nolint:gosec // j is 0 to 31
	}
	if vals[51]&0x0f != 0 { // 52 symbols hold 260 bits: the last four are padding
		return nil, ErrRecoveryMalformed
	}
	key := make([]byte, 32)
	var acc uint64
	bits, k := 0, 0
	for i := 0; i < 52 && k < 32; i++ {
		acc = acc<<5 | uint64(vals[i])
		bits += 5
		if bits >= 8 {
			key[k] = byte(acc >> (bits - 8)) //nolint:gosec // keeps the low 8 bits on purpose
			k++
			bits -= 8
		}
	}
	if subtle.ConstantTimeCompare([]byte(RecoveryCheck(key)), []byte(rest[52:])) != 1 {
		return nil, ErrRecoveryChecksum
	}
	if allZero(key) {
		return nil, ErrRecoveryZero
	}
	return key, nil
}

// GeneratedPassphrase turns 15 random bytes (120 bits) into 24 symbols in six groups of four.
// The text, hyphens included, is the passphrase: Bridge never changes what it is given.
func GeneratedPassphrase(random15 []byte) string {
	if len(random15) != 15 {
		panic("15 bytes")
	}
	return group(base32Symbols(random15, 24), 4)
}

var ErrPassphraseRule = errors.New("passphrase.invalid")

// ValidChosenPassphrase: 16 to 128 bytes of printable ASCII, with no space at either end. ASCII only,
// so that no implementation needs Unicode normalization to compare what was typed.
func ValidChosenPassphrase(p string) error {
	if len(p) < 16 || len(p) > 128 {
		return ErrPassphraseRule
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] > 0x7e {
			return ErrPassphraseRule
		}
	}
	if strings.TrimSpace(p) != p {
		return ErrPassphraseRule
	}
	return nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
