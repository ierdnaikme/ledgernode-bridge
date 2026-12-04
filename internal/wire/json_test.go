package wire

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/vectors"
)

// Every refusal spec/conventions.md, sections 2 and 3, lists, one row each, with an accepted control.
func TestParseRefusals(t *testing.T) {
	const good = `{"a":1,"b":"x","c":[true,null]}`
	if _, err := Parse([]byte(good), 1024); err != nil {
		t.Fatalf("control document refused: %v", err)
	}
	cases := []struct{ name, doc string }{
		{"white space between tokens", `{"a":1, "b":"x","c":[true,null]}`},
		{"white space at the end", good + " "},
		{"white space at the start", " " + good},
		{"members out of order", `{"b":"x","a":1,"c":[true,null]}`},
		{"duplicate member", `{"a":1,"a":1,"b":"x","c":[true,null]}`},
		{"escape in a string", `{"a":1,"b":"` + "\\" + `u0078","c":[true,null]}`},
		{"escaped slash", `{"a":1,"b":"\/","c":[true,null]}`},
		{"non-ASCII text", `{"a":1,"b":"é","c":[true,null]}`},
		{"control character", "{\"a\":1,\"b\":\"\t\",\"c\":[true,null]}"},
		{"fraction", `{"a":1.0,"b":"x","c":[true,null]}`},
		{"exponent", `{"a":1e0,"b":"x","c":[true,null]}`},
		{"leading zero", `{"a":01,"b":"x","c":[true,null]}`},
		{"negative number", `{"a":-1,"b":"x","c":[true,null]}`},
		{"negative zero", `{"a":-0,"b":"x","c":[true,null]}`},
		{"trailing data", good + `{}`},
		{"not an object", `[1]`},
		{"empty", ``},
		{"invalid UTF-8", "{\"a\":1,\"b\":\"\xff\",\"c\":[true,null]}"},
		{"number above 64 bits", `{"a":18446744073709551616,"b":"x","c":[true,null]}`},
	}
	for _, c := range cases {
		if _, err := Parse([]byte(c.doc), 1024); err == nil {
			t.Errorf("%s: accepted %q", c.name, c.doc)
		}
	}
	if _, err := Parse([]byte(good), len(good)-1); err == nil {
		t.Error("a document above the cap was accepted")
	}
}

func TestValueRefusals(t *testing.T) {
	if _, err := UnB64("AAAA", 3); err != nil {
		t.Fatalf("control: %v", err)
	}
	for _, s := range []string{"AAA=", "AA+A", "AA/A", "AB", "AAAA "} {
		if _, err := UnB64Any(s); err == nil {
			t.Errorf("base64url %q accepted", s)
		}
	}
	if _, err := UnB64("AAAA", 4); err == nil {
		t.Error("wrong length accepted")
	}

	if !ValidUUID("6a6b6c6d-6e6f-4071-b273-747576777879") {
		t.Fatal("control UUID refused")
	}
	for _, s := range []string{
		"00000000-0000-0000-0000-000000000000",
		"6A6B6C6D-6E6F-4071-B273-747576777879",
		"6a6b6c6d6e6f4071b273747576777879",
		"{6a6b6c6d-6e6f-4071-b273-747576777879}",
		"6a6b6c6d-6e6f-4071-b273-74757677787",
		"6a6b6c6d-6e6f-4071-b273-74757677787g",
	} {
		if ValidUUID(s) {
			t.Errorf("UUID %q accepted", s)
		}
	}

	if _, err := ParseTime("2026-12-02T12:00:00Z"); err != nil {
		t.Fatalf("control time: %v", err)
	}
	for _, s := range []string{"2026-12-02T12:00:00.5Z", "2026-12-02T12:00:00+00:00", "2026-12-02 12:00:00Z", "2026-02-30T12:00:00Z", "2026-12-02T12:00:60Z"} {
		if _, err := ParseTime(s); err == nil {
			t.Errorf("time %q accepted", s)
		}
	}

	o, err := Parse([]byte(`{"a":9007199254740991,"b":9007199254740992}`), 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := o.Int("a"); !ok {
		t.Error("2^53 - 1 refused")
	}
	if _, ok := o.Int("b"); ok {
		t.Error("2^53 accepted as an integer")
	}
	if _, ok := o.U64("b"); !ok {
		t.Error("2^53 refused where the full range is allowed")
	}

	if !PlainText(" ~") || PlainText(`"`) || PlainText(`\`) || PlainText("\x7f") {
		t.Error("plain text rule")
	}

	if _, err := ParseP256("BFRL_9d8uU5XB1Qf7tdd6gbkSld1HOItWnpaevjML-_n_FfAAksD2xZP4V4mthGz-nRTZWG2kkwGYMww2reDXHA"); err != nil {
		t.Fatalf("control point: %v", err)
	}
	off := make([]byte, 65)
	off[0] = 4
	off[64] = 1
	if _, err := ParseP256(B64(off)); err == nil {
		t.Error("a point off the curve was accepted")
	}
}

func TestMarshalSortsAndRefuses(t *testing.T) {
	b, err := Marshal(Object{"b": uint64(2), "a": []any{"x", nil, false}, "c": Object{"z": 1, "y": "q"}})
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"a":["x",null,false],"b":2,"c":{"y":"q","z":1}}` {
		t.Fatalf("got %s", b)
	}
	for _, v := range []any{Object{"a": "é"}, Object{"a": -1}, Object{"a": 1.5}, Object{"a\"": 1},
		Object{"a": int64(MaxInt + 1)}} {
		if _, err := Marshal(v); err == nil {
			t.Errorf("%v written", v)
		}
	}
}

func FuzzWriterReaderAgree(f *testing.F) {
	f.Add("a", "b", uint64(1), true)
	f.Add("", "z", uint64(MaxInt), false)
	f.Fuzz(func(t *testing.T, k1, k2 string, n uint64, flag bool) {
		if !PlainText(k1) || !PlainText(k2) || k1 == k2 || n > MaxInt {
			t.Skip()
		}
		doc := Object{k1: n, k2: []any{k1, flag, nil, Object{k2: k1}}}
		b, err := Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		o, err := Parse(b, len(b))
		if err != nil {
			t.Fatalf("reader refused what the writer wrote: %s", b)
		}
		again, _ := Marshal(o)
		if !bytes.Equal(again, b) {
			t.Fatalf("changed: %s -> %s", b, again)
		}
	})
}

// Documents inherited from ln-unseal and ln-pair keep their frozen member order.
var frozenOrders = map[string][]string{
	"challenge":  {"unseal_protocol", "unseal_version", "connector_id", "recipient_id", "unlock_slot_id", "storage_key_epoch", "boot_id", "challenge_id", "challenge", "unseal_public_key", "expires_at"},
	"request":    {"unseal_protocol", "unseal_version", "connector_id", "recipient_id", "unlock_slot_id", "storage_key_epoch", "boot_id", "challenge_id", "challenge", "expires_at", "operation", "encapsulated_key", "ciphertext"},
	"plaintext":  {"v", "device_unlock_credential", "acknowledged_export_ids"},
	"enrollment": {"v", "device_unlock_credential"},
}

// Every canonical document in the vector files reads and writes back byte for byte.
func TestVectorDocumentsRoundTrip(t *testing.T) {
	count := 0
	for _, name := range []string{"pairing-v1.json", "unlock-v1.json", "sync-v1.json", "outbox-v1.json"} {
		var walk func(v any, path []string)
		walk = func(v any, path []string) {
			switch x := v.(type) {
			case vectors.Doc:
				for k, e := range x {
					walk(e, append(append([]string(nil), path...), k))
				}
			case []any:
				for _, e := range x {
					walk(e, path)
				}
			case string:
				p := strings.Join(path, ".")
				if !strings.HasPrefix(x, "{") || strings.Contains(p, "rejection") || strings.Contains(p, "paste_variants") {
					return
				}
				count++
				var keys []string
				switch p {
				case "challenge.doc":
					keys = frozenOrders["challenge"]
				case "request.doc":
					keys = frozenOrders["request"]
				case "request.plaintext":
					keys = frozenOrders["plaintext"]
				case "enrollment.plaintext":
					keys = frozenOrders["enrollment"]
				}
				if keys != nil {
					o, err := ParseOrdered([]byte(x), 1<<20, keys)
					if err != nil {
						t.Errorf("%s %s: %v", name, p, err)
						return
					}
					if b, _ := Marshal(Ordered{Keys: keys, Values: o}); string(b) != x {
						t.Errorf("%s %s: written back differently", name, p)
					}
					return
				}
				o, err := Parse([]byte(x), 1<<20)
				if err != nil {
					t.Errorf("%s %s: %v: %.80s", name, p, err, x)
					return
				}
				if b, _ := Marshal(o); string(b) != x {
					t.Errorf("%s %s: written back differently", name, p)
				}
			}
		}
		walk(vectors.Load(t, name), nil)
	}
	if count < 75 {
		t.Fatalf("only %d documents found; the walk is broken", count)
	}
}
