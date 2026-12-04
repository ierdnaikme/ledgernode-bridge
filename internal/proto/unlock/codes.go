package unlock

import (
	"crypto/subtle"
	"strings"

	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// alphabet is Crockford's base32 in lower case.
const alphabet = "0123456789abcdefghjkmnpqrstvwxyz"

// RecoveryPrefix starts every recovery code.
const RecoveryPrefix = "lnbrc1"

// Errors of the recovery code reader and the passphrase rules.
const (
	ErrRecoveryMalformed wire.Name = "recovery.malformed"
	ErrRecoveryChecksum  wire.Name = "recovery.checksum"
	ErrRecoveryZeroKey   wire.Name = "recovery.zero_key"
	ErrPassphraseInvalid wire.Name = "passphrase.invalid"
)

// symbols reads b as base32 symbols, most significant bit first, padding with zero bits.
func symbols(b []byte, n int) string {
	out := make([]byte, 0, n)
	var acc uint32
	bits, i := 0, 0
	for len(out) < n {
		if bits < 5 {
			acc <<= 8
			if i < len(b) {
				acc |= uint32(b[i])
			}
			i++
			bits += 8
		}
		out = append(out, alphabet[(acc>>(bits-5))&31])
		bits -= 5
		acc &= 1<<bits - 1
	}
	return string(out)
}

func groups(s string) string {
	parts := make([]string, 0, len(s)/4+1)
	for len(s) > 4 {
		parts = append(parts, s[:4])
		s = s[4:]
	}
	return strings.Join(append(parts, s), "-")
}

func recoveryChecksum(key []byte) string {
	return symbols(wire.SHA256(append([]byte(wire.DomainRecovery), key...)), 4)
}

// RecoveryText prints a 32-byte recovery key: the prefix and 56 symbols in groups of four, the last
// four being the checksum (spec/unlock.md, section 5).
func RecoveryText(key []byte) string {
	return RecoveryPrefix + "-" + groups(symbols(key, 52)+recoveryChecksum(key))
}

// ParseRecovery reads a typed recovery code. It ignores case, spaces, tabs and hyphens, reads o as 0
// and i and l as 1 after the prefix, and compares the checksum in constant time.
func ParseRecovery(text string) ([]byte, error) {
	s := strings.ToLower(text)
	s = strings.NewReplacer(" ", "", "\t", "", "-", "").Replace(s)
	rest, ok := strings.CutPrefix(s, RecoveryPrefix)
	if !ok || len(rest) != 56 {
		return nil, ErrRecoveryMalformed
	}
	rest = strings.NewReplacer("o", "0", "i", "1", "l", "1").Replace(rest)
	vals := make([]byte, 56)
	for i := range vals {
		j := strings.IndexByte(alphabet, rest[i])
		if j < 0 {
			return nil, ErrRecoveryMalformed
		}
		vals[i] = byte(j) //nolint:gosec // 0 to 31
	}
	// 52 symbols hold 260 bits for a 256-bit key: the last symbol's four low bits are padding.
	if vals[51]&0x0f != 0 {
		return nil, ErrRecoveryMalformed
	}
	key := make([]byte, 0, 32)
	var acc uint32
	bits := 0
	for i := 0; i < 52 && len(key) < 32; i++ {
		acc = acc<<5 | uint32(vals[i])
		bits += 5
		if bits >= 8 {
			key = append(key, byte(acc>>(bits-8))) //nolint:gosec // the low eight bits
			bits -= 8
			acc &= 1<<bits - 1
		}
	}
	if subtle.ConstantTimeCompare([]byte(recoveryChecksum(key)), []byte(rest[52:])) != 1 {
		return nil, ErrRecoveryChecksum
	}
	if wire.IsZero(key) {
		return nil, ErrRecoveryZeroKey
	}
	return key, nil
}

// GeneratedPassphrase turns 15 random bytes into 24 symbols in six groups of four. The hyphens are
// part of the passphrase.
func GeneratedPassphrase(random15 []byte) (string, error) {
	if len(random15) != 15 {
		return "", ErrPassphraseInvalid
	}
	return groups(symbols(random15, 24)), nil
}

// CheckChosenPassphrase: 16 to 128 bytes of printable ASCII, with no space at either end.
func CheckChosenPassphrase(p string) error {
	if len(p) < 16 || len(p) > 128 || p[0] == ' ' || p[len(p)-1] == ' ' {
		return ErrPassphraseInvalid
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] > 0x7e {
			return ErrPassphraseInvalid
		}
	}
	return nil
}
