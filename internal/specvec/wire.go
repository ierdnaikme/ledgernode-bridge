// Package specvec is the reference implementation behind the committed protocol test vectors in
// spec/vectors. It implements every construction those files publish, and the checks a reader runs,
// so that the expected verdicts in the files come from running code, not from transcription.
//
// It is test tooling: nothing in the Bridge program imports it.
package specvec

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Domain strings that Bridge adds. The inherited ones are in unlock.go and sync.go.
const (
	DomainPairConfirm = "LNBRIDGE-PAIR-CONFIRM-v1"
	DomainSigned      = "LNBRIDGE-SIGNED-v1"
	DomainPhoneSig    = "LNBRIDGE-PHONE-SIG-v1"
	DomainRecovery    = "LNBRIDGE-RECOVERY-CHECK-v1"
)

// ---- base64url

// B64 is unpadded base64url.
func B64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// UnB64 accepts only canonical unpadded base64url of exactly n bytes.
func UnB64(s string, n int) ([]byte, bool) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != n || B64(b) != s {
		return nil, false
	}
	return b, true
}

// UnB64Any accepts canonical unpadded base64url of any length.
func UnB64Any(s string) ([]byte, bool) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || B64(b) != s {
		return nil, false
	}
	return b, true
}

// ---- framing

// Frame is uint32_be(len(x)) || x.
func Frame(x []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(x))), x...) //nolint:gosec // every framed value is far below 4 GiB
}

// FrameText frames the canonical text of each value.
func FrameText(xs ...string) []byte {
	var out []byte
	for _, x := range xs {
		out = append(out, Frame([]byte(x))...)
	}
	return out
}

// ---- identifiers

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ValidUUID is lowercase canonical text and not all zero.
func ValidUUID(s string) bool {
	return uuidRE.MatchString(s) && s != "00000000-0000-0000-0000-000000000000"
}

// RawUUID returns the 16 bytes of a valid UUID.
func RawUUID(s string) []byte {
	h := strings.ReplaceAll(s, "-", "")
	out := make([]byte, 16)
	for i := range out {
		v, _ := strconv.ParseUint(h[2*i:2*i+2], 16, 8)
		out[i] = byte(v)
	}
	return out
}

// UUIDFromBytes formats 16 bytes as a version 4 UUID (the version and variant bits are set).
func UUIDFromBytes(b []byte) string {
	u := append([]byte(nil), b[:16]...)
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	h := fmt.Sprintf("%x", u)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// ---- keys

// ValidP256 is a 65-byte uncompressed point on the curve, as 87 characters of base64url.
func ValidP256(s string) bool {
	b, ok := UnB64(s, 65)
	if !ok || b[0] != 4 {
		return false
	}
	_, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), b)
	return err == nil
}

// KeyID is SHA-256 of a public key's bytes.
func KeyID(pub []byte) []byte {
	h := sha256.Sum256(pub)
	return h[:]
}

// ---- origins

// ValidPhoneOrigin: https:// and a lowercase DNS name with at least one dot. No port, path, query,
// fragment, userinfo or trailing dot.
func ValidPhoneOrigin(s string) bool {
	h, ok := strings.CutPrefix(s, "https://")
	return ok && validDNS(h)
}

func validDNS(h string) bool {
	if len(h) < 3 || len(h) > 253 || !strings.Contains(h, ".") {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if len(l) < 1 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-'
			if !ok {
				return false
			}
		}
	}
	return true
}

// ---- time

// RFC3339 formats whole-second UTC.
func RFC3339(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// ParseRFC3339 accepts only whole-second UTC text that re-encodes identically.
func ParseRFC3339(s string) (time.Time, bool) {
	t, err := time.Parse("2006-01-02T15:04:05Z", s)
	if err != nil || RFC3339(t) != s {
		return time.Time{}, false
	}
	return t, true
}

// ---- canonical JSON

// Obj is a JSON object. Canonical encoding sorts its members by name, byte by byte.
type Obj map[string]any

// Ordered is a JSON object whose member order is fixed by a frozen inherited document.
type Ordered struct {
	Keys []string
	Vals map[string]any
}

var errNotCanonical = errors.New("not canonical")

// Canon encodes v canonically: no insignificant white space, object members in byte order of their
// names, strings of printable ASCII without '"' or '\', integers in minimal decimal.
func Canon(v any) []byte {
	var b bytes.Buffer
	if err := canon(&b, v); err != nil {
		panic(err)
	}
	return b.Bytes()
}

func canon(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case int:
		b.WriteString(strconv.FormatInt(int64(x), 10))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case uint64:
		b.WriteString(strconv.FormatUint(x, 10))
	case string:
		if !PlainText(x) {
			return fmt.Errorf("string %q is not plain text", x)
		}
		b.WriteByte('"')
		b.WriteString(x)
		b.WriteByte('"')
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := canon(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case []string:
		a := make([]any, len(x))
		for i := range x {
			a[i] = x[i]
		}
		return canon(b, a)
	case Obj:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return canon(b, Ordered{Keys: keys, Vals: x})
	case Ordered:
		b.WriteByte('{')
		for i, k := range x.Keys {
			if i > 0 {
				b.WriteByte(',')
			}
			if !PlainText(k) {
				return fmt.Errorf("name %q is not plain text", k)
			}
			b.WriteString(`"` + k + `":`)
			if err := canon(b, x.Vals[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("unsupported %T", v)
	}
	return nil
}

// PlainText is printable ASCII (0x20 to 0x7E) without '"' and '\'. Every string in a Bridge document
// is plain text, so no document ever needs an escape.
func PlainText(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// ParseCanonical reads one canonical document: it must decode, and re-encoding what it decoded must
// give the same bytes. That one comparison rejects white space, member order, duplicate members,
// escapes, non-ASCII text, fractions, exponents and trailing data.
func ParseCanonical(b []byte, max int) (Obj, error) {
	if len(b) > max {
		return nil, errNotCanonical
	}
	v, err := decode(b)
	if err != nil {
		return nil, err
	}
	o, ok := v.(Obj)
	if !ok {
		return nil, errNotCanonical
	}
	var out bytes.Buffer
	if canon(&out, o) != nil || !bytes.Equal(out.Bytes(), b) {
		return nil, errNotCanonical
	}
	return o, nil
}

// ParseOrdered reads one document whose member order is fixed: the member set must be exactly keys,
// and re-encoding in that order must give the same bytes.
func ParseOrdered(b []byte, max int, keys []string) (Obj, error) {
	if len(b) > max {
		return nil, errNotCanonical
	}
	v, err := decode(b)
	if err != nil {
		return nil, err
	}
	o, ok := v.(Obj)
	if !ok || len(o) != len(keys) {
		return nil, errNotCanonical
	}
	for _, k := range keys {
		if _, ok := o[k]; !ok {
			return nil, errNotCanonical
		}
	}
	var out bytes.Buffer
	if canon(&out, Ordered{Keys: keys, Vals: o}) != nil || !bytes.Equal(out.Bytes(), b) {
		return nil, errNotCanonical
	}
	return o, nil
}

func decode(b []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, errNotCanonical
	}
	if d.More() {
		return nil, errNotCanonical
	}
	return normalize(v)
}

func normalize(v any) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		o := Obj{}
		for k, e := range x {
			n, err := normalize(e)
			if err != nil {
				return nil, err
			}
			o[k] = n
		}
		return o, nil
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			n, err := normalize(e)
			if err != nil {
				return nil, err
			}
			out[i] = n
		}
		return out, nil
	case json.Number:
		u, err := strconv.ParseUint(string(x), 10, 64)
		if err != nil {
			return nil, errNotCanonical
		}
		return u, nil
	default:
		return v, nil
	}
}

// Members checks that o has exactly the names given.
func Members(o Obj, names ...string) bool {
	if len(o) != len(names) {
		return false
	}
	for _, n := range names {
		if _, ok := o[n]; !ok {
			return false
		}
	}
	return true
}

// Str reads a string member.
func Str(o Obj, k string) (string, bool) {
	s, ok := o[k].(string)
	return s, ok
}

// Int reads an integer member in the range 0 to 2^53 - 1.
func Int(o Obj, k string) (uint64, bool) {
	u, ok := o[k].(uint64)
	return u, ok && u <= 1<<53-1
}

// U64 reads an integer member in the unsigned 64-bit range (inherited documents only).
func U64(o Obj, k string) (uint64, bool) {
	u, ok := o[k].(uint64)
	return u, ok
}

// SHA256 returns the digest as a slice.
func SHA256(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

// Hex is lowercase hex.
func Hex(b []byte) string { return fmt.Sprintf("%x", b) }
