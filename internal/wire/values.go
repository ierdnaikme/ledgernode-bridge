// Package wire holds the encodings every Bridge document shares: canonical values, canonical JSON,
// framing, signed documents and the phone's request signatures (spec/conventions.md).
package wire

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// MaxInt is the largest integer a Bridge document carries (spec/conventions.md, section 2).
const MaxInt = 1<<53 - 1

// ErrValue reports a value that breaks its encoding rule.
var ErrValue = errors.New("wire: invalid value")

// B64 encodes unpadded base64url.
func B64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// UnB64 decodes canonical unpadded base64url of exactly n bytes. Padding, '+', '/' and unused trailing
// bits are refused because the text must encode back to itself.
func UnB64(s string, n int) ([]byte, error) {
	b, err := UnB64Any(s)
	if err != nil || len(b) != n {
		return nil, ErrValue
	}
	return b, nil
}

// UnB64Any decodes canonical unpadded base64url of any length.
func UnB64Any(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || B64(b) != s {
		return nil, ErrValue
	}
	return b, nil
}

// Frame returns uint32_be(len(x)) || x (spec/conventions.md, section 4).
func Frame(x []byte) []byte {
	out := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(x)), uint32(len(x))) //nolint:gosec // framed values are far below 4 GiB
	return append(out, x...)
}

// FrameText frames each text value as its ASCII bytes and concatenates the frames.
func FrameText(xs ...string) []byte {
	var out []byte
	for _, x := range xs {
		out = append(out, Frame([]byte(x))...)
	}
	return out
}

// UUID is the 16 raw bytes of a UUID.
type UUID [16]byte

// ParseUUID reads lowercase canonical UUID text and refuses the all-zero UUID.
func ParseUUID(s string) (UUID, error) {
	var u UUID
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return u, ErrValue
	}
	h := s[0:8] + s[9:13] + s[14:18] + s[19:23] + s[24:36]
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return u, ErrValue
		}
	}
	if _, err := hex.Decode(u[:], []byte(h)); err != nil {
		return u, ErrValue
	}
	if u.IsZero() {
		return u, ErrValue
	}
	return u, nil
}

// ValidUUID reports whether s is lowercase canonical UUID text, not all zero.
func ValidUUID(s string) bool {
	_, err := ParseUUID(s)
	return err == nil
}

// NewUUID makes a random version 4 UUID.
func NewUUID() UUID {
	var u UUID
	_, _ = rand.Read(u[:])
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	return u
}

// IsZero reports the all-zero UUID.
func (u UUID) IsZero() bool { return u == UUID{} }

// String is the lowercase canonical text.
func (u UUID) String() string {
	h := hex.EncodeToString(u[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// Bytes returns the 16 raw bytes.
func (u UUID) Bytes() []byte { return append([]byte(nil), u[:]...) }

// ParseP256 reads a P-256 public key: 87 characters of base64url for a 65-byte uncompressed point on
// the curve.
func ParseP256(s string) ([]byte, error) {
	b, err := UnB64(s, 65)
	if err != nil {
		return nil, err
	}
	if !ValidP256Bytes(b) {
		return nil, ErrValue
	}
	return b, nil
}

// ValidP256Bytes reports whether b is an uncompressed P-256 point on the curve.
func ValidP256Bytes(b []byte) bool {
	if len(b) != 65 || b[0] != 4 {
		return false
	}
	_, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), b)
	return err == nil
}

// ParseEd25519Public reads an Ed25519 public key: 43 characters of base64url for 32 bytes.
func ParseEd25519Public(s string) ([]byte, error) { return UnB64(s, 32) }

// KeyID is the SHA-256 of a public key's bytes.
func KeyID(pub []byte) []byte { return SHA256(pub) }

// SHA256 returns the digest as a slice.
func SHA256(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

const timeLayout = "2006-01-02T15:04:05Z"

// FormatTime writes whole-second UTC.
func FormatTime(t time.Time) string { return t.UTC().Truncate(time.Second).Format(timeLayout) }

// ParseTime reads whole-second UTC text that writes back to the same text.
func ParseTime(s string) (time.Time, error) {
	t, err := time.Parse(timeLayout, s)
	if err != nil || FormatTime(t) != s {
		return time.Time{}, ErrValue
	}
	return t, nil
}

// PlainText reports printable ASCII (0x20 to 0x7E) without '"' and '\'.
func PlainText(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// IsZero reports a byte string of only zeros (an empty one counts as zero).
func IsZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// ValidDNSName is a lowercase DNS name with at least one dot, labels of 1 to 63 characters of a-z, 0-9
// and '-', not starting or ending with '-', at most 253 characters and no trailing dot.
func ValidDNSName(h string) bool {
	if len(h) > 253 || !strings.Contains(h, ".") {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if len(l) < 1 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}
