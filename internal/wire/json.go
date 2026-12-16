package wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
)

// ErrNotCanonical reports a JSON document that is not canonical (spec/conventions.md, section 3).
var ErrNotCanonical = errors.New("wire: not canonical JSON")

// Object is a decoded JSON object. Its values are nil, bool, uint64, string, []any or Object.
type Object map[string]any

// Ordered is an object written in a fixed member order. Only the two documents inherited from
// ln-unseal version 1 use it.
type Ordered struct {
	Keys   []string
	Values map[string]any
}

// Marshal writes v canonically: no white space, members sorted by name byte by byte, plain-text
// strings, integers in minimal decimal. Values may be nil, bool, int, int64, uint64, string, []string,
// []any, Object, map[string]any and Ordered.
func Marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := write(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// MustMarshal is Marshal for values the caller built from checked parts.
func MustMarshal(v any) []byte {
	b, err := Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func write(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case int:
		if x < 0 || x > MaxInt {
			return ErrValue
		}
		b.WriteString(strconv.Itoa(x))
	case int64:
		if x < 0 || x > MaxInt {
			return ErrValue
		}
		b.WriteString(strconv.FormatInt(x, 10))
	case uint64:
		// The full range: inherited documents allow it (spec/conventions.md, section 2), and a
		// reader's Int refuses above MaxInt.
		b.WriteString(strconv.FormatUint(x, 10))
	case string:
		if !PlainText(x) {
			return ErrValue
		}
		b.WriteByte('"')
		b.WriteString(x)
		b.WriteByte('"')
	case []string:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := write(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := write(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case Object:
		return writeSorted(b, x)
	case map[string]any:
		return writeSorted(b, x)
	case Ordered:
		b.WriteByte('{')
		for i, k := range x.Keys {
			if i > 0 {
				b.WriteByte(',')
			}
			if !PlainText(k) {
				return ErrValue
			}
			val, ok := x.Values[k]
			if !ok {
				return ErrValue
			}
			b.WriteByte('"')
			b.WriteString(k)
			b.WriteString(`":`)
			if err := write(b, val); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return ErrValue
	}
	return nil
}

func writeSorted(b *bytes.Buffer, m map[string]any) error {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return write(b, Ordered{Keys: keys, Values: m})
}

// Parse reads one canonical JSON object of at most max bytes: it decodes, writes what it decoded
// canonically and refuses the document unless the two are identical.
func Parse(b []byte, max int) (Object, error) {
	o, err := decodeObject(b, max)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if write(&out, o) != nil || !bytes.Equal(out.Bytes(), b) {
		return nil, ErrNotCanonical
	}
	return o, nil
}

// ParseOrdered reads one object whose members are exactly keys, written in that order.
func ParseOrdered(b []byte, max int, keys []string) (Object, error) {
	o, err := decodeObject(b, max)
	if err != nil {
		return nil, err
	}
	if !o.Exact(keys...) {
		return nil, ErrNotCanonical
	}
	var out bytes.Buffer
	if write(&out, Ordered{Keys: keys, Values: o}) != nil || !bytes.Equal(out.Bytes(), b) {
		return nil, ErrNotCanonical
	}
	return o, nil
}

func decodeObject(b []byte, max int) (Object, error) {
	if len(b) > max || len(b) == 0 || b[0] != '{' {
		return nil, ErrNotCanonical
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, ErrNotCanonical
	}
	if d.More() || d.InputOffset() != int64(len(b)) {
		return nil, ErrNotCanonical
	}
	n, err := normalize(v)
	if err != nil {
		return nil, err
	}
	o, ok := n.(Object)
	if !ok {
		return nil, ErrNotCanonical
	}
	return o, nil
}

func normalize(v any) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		o := make(Object, len(x))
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
			return nil, ErrNotCanonical
		}
		return u, nil
	default:
		return v, nil
	}
}

// Exact reports whether o has exactly the members named.
func (o Object) Exact(names ...string) bool {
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
func (o Object) Str(k string) (string, bool) {
	s, ok := o[k].(string)
	return s, ok
}

// Int reads an integer member from 0 to 2^53 - 1.
func (o Object) Int(k string) (uint64, bool) {
	u, ok := o[k].(uint64)
	return u, ok && u <= MaxInt
}

// U64 reads an integer member in the full unsigned 64-bit range, for inherited documents only.
func (o Object) U64(k string) (uint64, bool) {
	u, ok := o[k].(uint64)
	return u, ok
}

// Obj reads an object member.
func (o Object) Obj(k string) (Object, bool) {
	v, ok := o[k].(Object)
	return v, ok
}

// Arr reads an array member.
func (o Object) Arr(k string) ([]any, bool) {
	v, ok := o[k].([]any)
	return v, ok
}

// IsNull reports a member present with the value null.
func (o Object) IsNull(k string) bool {
	v, ok := o[k]
	return ok && v == nil
}
