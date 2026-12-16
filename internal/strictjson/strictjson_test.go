package strictjson

import (
	"encoding/json"
	"errors"
	"testing"
)

type document struct {
	Version uint16          `json:"v"`
	Name    string          `json:"name"`
	Count   json.RawMessage `json:"count"`
}

func TestDecodeAcceptsExactShape(t *testing.T) {
	t.Parallel()
	var value document
	if err := Decode([]byte(`{"v":1,"name":"a","count":7}`), 128, &value); err != nil {
		t.Fatal(err)
	}
	if value.Version != 1 || value.Name != "a" || string(value.Count) != "7" {
		t.Fatalf("decoded %+v", value)
	}
}

func TestDecodeRejectsHostileShapes(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"empty":            ``,
		"not_an_object":    `[1]`,
		"unknown_field":    `{"v":1,"name":"a","count":7,"extra":1}`,
		"duplicate_member": `{"v":1,"v":1,"name":"a","count":7}`,
		"trailing_content": `{"v":1,"name":"a","count":7} {"v":1}`,
		"trailing_comma":   `{"v":1,"name":"a","count":7,}`,
		"quoted_version":   `{"v":"1","name":"a","count":7}`,
		"float_version":    `{"v":1.5,"name":"a","count":7}`,
		"invalid_utf8":     "{\"v\":1,\"name\":\"\xff\",\"count\":7}",
	}
	for name, input := range cases {
		var value document
		if err := Decode([]byte(input), 128, &value); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s decoded: %v", name, err)
		}
	}
}

func TestDecodeEnforcesSizeCap(t *testing.T) {
	t.Parallel()
	input := []byte(`{"v":1,"name":"aaaaaaaaaa","count":7}`)
	var value document
	if err := Decode(input, len(input)-1, &value); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized document decoded: %v", err)
	}
	if err := Decode(input, len(input), &value); err != nil {
		t.Fatal(err)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{"v":1,"name":"a","count":7}`))
	f.Add([]byte(`{"v":1,"v":2}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, input []byte) {
		var value document
		if err := Decode(input, 4096, &value); err != nil {
			return
		}
		if HasDuplicateKeys(input) {
			t.Fatal("a document with duplicate keys was accepted")
		}
	})
}

// TestDecodeRequiresExactMemberSpelling covers Go's case-insensitive tag matching, which would
// otherwise let a differently spelled member satisfy a frozen contract.
func TestDecodeRequiresExactMemberSpelling(t *testing.T) {
	t.Parallel()
	var value document
	if err := Decode([]byte(`{"v":1,"NAME":"a","count":7}`), 128, &value); !errors.Is(err, ErrInvalid) {
		t.Fatalf("uppercase member accepted: %v", err)
	}
	if err := Decode([]byte(`{"V":1,"name":"a","count":7}`), 128, &value); !errors.Is(err, ErrInvalid) {
		t.Fatalf("uppercase version accepted: %v", err)
	}
}

type nested struct {
	Item  *document  `json:"item"`
	Items []document `json:"items"`
}

func TestDecodeChecksNestedMembers(t *testing.T) {
	t.Parallel()
	var value nested
	if err := Decode([]byte(`{"item":{"v":1,"name":"a","count":7},"items":[]}`), 256, &value); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"nested_case":      `{"item":{"v":1,"NAME":"a","count":7},"items":[]}`,
		"nested_duplicate": `{"item":{"v":1,"v":2,"name":"a","count":7},"items":[]}`,
		"element_case":     `{"item":null,"items":[{"v":1,"NAME":"a","count":7}]}`,
	}
	for name, input := range cases {
		var value nested
		if err := Decode([]byte(input), 256, &value); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
}
