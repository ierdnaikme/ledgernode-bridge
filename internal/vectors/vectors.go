// Package vectors loads the protocol test vectors in spec/vectors for tests.
package vectors

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Doc is one decoded vector file or a part of it.
type Doc = map[string]any

// Dir returns the absolute path of spec/vectors.
func Dir() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "spec", "vectors")
}

// Load decodes one vector file. Numbers are float64, which is exact for every number the files hold.
func Load(t testing.TB, name string) Doc {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(Dir(), name)) //nolint:gosec // a fixed folder of the repository
	if err != nil {
		t.Fatal(err)
	}
	var d Doc
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// Get walks a path of member names and list indexes (as int).
func Get(t testing.TB, d any, path ...any) any {
	t.Helper()
	v := d
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, ok := v.(Doc)
			if !ok {
				t.Fatalf("vectors: %v is not an object", path)
			}
			v, ok = m[k]
			if !ok {
				t.Fatalf("vectors: no member %q in %v", k, path)
			}
		case int:
			l, ok := v.([]any)
			if !ok || k >= len(l) {
				t.Fatalf("vectors: bad index %d in %v", k, path)
			}
			v = l[k]
		}
	}
	return v
}

// S reads a string at a path.
func S(t testing.TB, d any, path ...any) string {
	t.Helper()
	s, ok := Get(t, d, path...).(string)
	if !ok {
		t.Fatalf("vectors: %v is not a string", path)
	}
	return s
}

// N reads a number at a path.
func N(t testing.TB, d any, path ...any) uint64 {
	t.Helper()
	f, ok := Get(t, d, path...).(float64)
	if !ok {
		t.Fatalf("vectors: %v is not a number", path)
	}
	return uint64(f)
}

// L reads a list of objects at a path.
func L(t testing.TB, d any, path ...any) []Doc {
	t.Helper()
	l, ok := Get(t, d, path...).([]any)
	if !ok {
		t.Fatalf("vectors: %v is not a list", path)
	}
	out := make([]Doc, len(l))
	for i, e := range l {
		out[i], _ = e.(Doc)
	}
	return out
}

// Hex decodes a hex string at a path.
func Hex(t testing.TB, d any, path ...any) []byte {
	t.Helper()
	b, err := hex.DecodeString(S(t, d, path...))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// B64 decodes a base64url string at a path.
func B64(t testing.TB, d any, path ...any) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.Strict().DecodeString(S(t, d, path...))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
