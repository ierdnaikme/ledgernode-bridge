package specvec

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/argon2"
)

const vectorDir = "../../spec/vectors"

// The committed files are exactly what the generator writes, so a spec change cannot drift from them.
func TestCommittedVectorsMatchGenerator(t *testing.T) {
	for name, want := range Generate() {
		got, err := os.ReadFile(filepath.Join(vectorDir, name)) //nolint:gosec // a fixed folder of the repository
		if err != nil {
			t.Fatalf("%s: %v (run go run ./internal/cmd/vectorgen)", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from the generator: run go run ./internal/cmd/vectorgen and review the diff", name)
		}
	}
}

func TestGeneratorIsDeterministic(t *testing.T) {
	a, b := Generate(), Generate()
	for n := range a {
		if !bytes.Equal(a[n], b[n]) {
			t.Errorf("%s changes between runs", n)
		}
	}
}

// The checks below read the files as a phone would, with the standard library, and do not call the
// generator's own builders. They catch a generator that is consistent with itself but not with the spec.

type doc = map[string]any

func load(t *testing.T, name string) doc {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vectorDir, name)) //nolint:gosec // a fixed folder of the repository
	if err != nil {
		t.Fatal(err)
	}
	var d doc
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func s(d doc, path ...string) string {
	var v any = d
	for _, p := range path {
		v = v.(doc)[p]
	}
	return v.(string)
}

func b64(t *testing.T, x string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.Strict().DecodeString(x)
	if err != nil {
		t.Fatalf("base64 %q: %v", x, err)
	}
	return b
}

func hx(t *testing.T, x string) []byte {
	t.Helper()
	b, err := hex.DecodeString(x)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fr(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b))) //nolint:gosec // test values are small
	return append(out, b...)
}

func verifyEnvelope(t *testing.T, key []byte, envelope string) []byte {
	t.Helper()
	var o struct{ Body, Signature string }
	if err := json.Unmarshal([]byte(envelope), &o); err != nil {
		t.Fatal(err)
	}
	inner := b64(t, o.Body)
	if !ed25519.Verify(key, append([]byte("LNBRIDGE-SIGNED-v1"), inner...), b64(t, o.Signature)) {
		t.Fatalf("signature does not verify: %.60s", envelope)
	}
	return inner
}

func TestPairingIndependently(t *testing.T) {
	d := load(t, "pairing-v1.json")
	in := d["inputs"].(doc)
	bridge := ed25519.NewKeyFromSeed(hx(t, s(in, "bridge_seed_hex"))).Public().(ed25519.PublicKey)
	if !bytes.Equal(bridge, b64(t, s(in, "bridge_public_key"))) {
		t.Fatal("bridge key")
	}

	cq := append(append(append(fr([]byte("1")), fr([]byte("lnbridge-pair"))...), fr([]byte(s(in, "origin")))...),
		fr([]byte(s(in, "bridge_public_key")))...)
	var cp []byte
	for _, x := range []string{"1", "lnbridge-pair", s(in, "installation_id"), s(in, "phone_signing_public_key"),
		s(in, "phone_recipient_public_key")} {
		cp = append(cp, fr([]byte(x))...)
	}
	m := hmac.New(sha256.New, b64(t, s(in, "pairing_secret")))
	m.Write(append(append([]byte("LNBRIDGE-PAIR-CONFIRM-v1"), fr(cq)...), fr(cp)...))
	if base64.RawURLEncoding.EncodeToString(m.Sum(nil)) != s(d, "confirmation", "confirmation_mac") {
		t.Error("confirmation MAC")
	}

	body := s(d, "complete", "body")
	sum := sha256.Sum256([]byte(body))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != s(d, "complete", "body_sha256") {
		t.Error("body hash")
	}
	inner := verifyEnvelope(t, bridge, s(d, "answer", "envelope"))
	if string(inner) != s(d, "answer", "inner") {
		t.Error("answer inner")
	}
	var a struct {
		RequestSHA256 string `json:"request_sha256"`
		BankKey       string `json:"bank_key"`
	}
	if err := json.Unmarshal(inner, &a); err != nil {
		t.Fatal(err)
	}
	if a.RequestSHA256 != s(d, "complete", "body_sha256") || a.BankKey != s(in, "bank_public_key") {
		t.Error("answer binding")
	}

	// The enrollment opens with the phone's recipient key and holds the credential.
	priv := hx(t, s(in, "phone_recipient_private_hex"))
	pt, ok := Open(priv, "ln-pair-unlock-enrollment-v1", hx(t, s(d, "enrollment", "aad_hex")),
		b64(t, s(d, "enrollment", "encapsulated_key")), b64(t, s(d, "enrollment", "ciphertext")))
	want := `{"v":1,"device_unlock_credential":"` + s(in, "device_unlock_credential") + `"}`
	if !ok || string(pt) != want || len(pt) != 80 {
		t.Errorf("enrollment opens to %q", pt)
	}
}

func TestSyncIndependently(t *testing.T) {
	d := load(t, "sync-v1.json")
	in := d["inputs"].(doc)
	bridge := b64(t, s(in, "bridge_public_key"))
	inner := verifyEnvelope(t, bridge, s(d, "challenge", "envelope"))
	var c struct{ Challenge string }
	if err := json.Unmarshal(inner, &c); err != nil {
		t.Fatal(err)
	}
	if string(b64(t, c.Challenge)) != s(d, "challenge", "doc") {
		t.Error("challenge doc")
	}

	// Bridge's side of the request.
	pt, ok := Open(hx(t, s(in, "challenge_private_hex")), "ln-unseal-request-v1", hx(t, s(d, "request", "aad_hex")),
		b64(t, s(d, "request", "encapsulated_key")), b64(t, s(d, "request", "ciphertext")))
	if !ok || string(pt) != s(d, "request", "plaintext") {
		t.Error("request does not open")
	}

	// The phone's signature, raw r||s over the framed message.
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), hx(t, s(in, "phone_signing_private_hex")))
	if err != nil {
		t.Fatal(err)
	}
	var msg []byte
	msg = append(msg, "LNBRIDGE-PHONE-SIG-v1"...)
	for _, x := range []string{"sync", s(in, "connector_id"), s(in, "recipient_id"), s(in, "idempotency_key")} {
		msg = append(msg, fr([]byte(x))...)
	}
	bs := sha256.Sum256([]byte(s(d, "body", "text")))
	msg = append(msg, fr(bs[:])...)
	if hex.EncodeToString(msg) != s(d, "signature", "message_hex") {
		t.Fatal("message")
	}
	h := sha256.Sum256(msg)
	for _, k := range []string{"signature", "signature_high_s"} {
		raw := b64(t, s(d, "signature", k))
		r, ss := new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])
		if len(raw) != 64 || !ecdsa.Verify(&priv.PublicKey, h[:], r, ss) {
			t.Errorf("%s does not verify", k)
		}
	}
}

func TestUnlockIndependently(t *testing.T) {
	d := load(t, "unlock-v1.json")
	for _, x := range d["passphrase_slots"].([]any) {
		sl := x.(doc)
		a := sl["argon2id"].(doc)
		cred := argon2.IDKey([]byte(sl["passphrase"].(string)), hx(t, a["salt_hex"].(string)),
			uint32(a["passes"].(float64)), uint32(a["memory_kib"].(float64)), uint8(a["parallelism"].(float64)), 32)
		if hex.EncodeToString(cred) != sl["credential_hex"].(string) {
			t.Errorf("%s: credential", sl["name"])
		}
	}
	for _, list := range []string{"slots", "passphrase_slots"} {
		for _, x := range d[list].([]any) {
			sl := x.(doc)
			seed, err := hkdf.Key(sha256.New, hx(t, sl["credential_hex"].(string)), hx(t, sl["salt_hex"].(string)),
				string(hx(t, sl["info_hex"].(string))), 32)
			if err != nil || hex.EncodeToString(seed) != sl["seed_hex"].(string) {
				t.Errorf("%s: seed", sl["name"])
			}
			priv, err := ecdh.P256().NewPrivateKey(hx(t, sl["private_key_hex"].(string)))
			if err != nil || hex.EncodeToString(priv.PublicKey().Bytes()) != sl["public_key_hex"].(string) {
				t.Errorf("%s: key pair", sl["name"])
			}
		}
	}
	root := d["root_key_hex"].(string)
	privs := map[string]string{}
	for _, list := range []string{"slots", "passphrase_slots"} {
		for _, x := range d[list].([]any) {
			// Both passphrase slots share an id; the wrapper is for the first (default cost).
			if _, seen := privs[x.(doc)["slot_id"].(string)]; !seen {
				privs[x.(doc)["slot_id"].(string)] = x.(doc)["private_key_hex"].(string)
			}
		}
	}
	for _, x := range d["root_wrappers"].([]any) {
		w := x.(doc)
		pk, ok := privs[w["slot_id"].(string)]
		if !ok {
			// The recovery slot's key comes from the recovery code; the generator test covers it.
			continue
		}
		pt, ok := Open(hx(t, pk), "ln-root-slot-wrapper-v1", hx(t, w["aad_hex"].(string)),
			hx(t, w["encapsulated_key_hex"].(string)), hx(t, w["ciphertext_hex"].(string)))
		if !ok || hex.EncodeToString(pt) != root {
			t.Errorf("%s wrapper does not open to the root", w["kind"])
		}
		if _, ok := Open(hx(t, pk), "ln-root-slot-wrapper-v1", hx(t, w["aad_with_next_epoch_hex"].(string)),
			hx(t, w["encapsulated_key_hex"].(string)), hx(t, w["ciphertext_hex"].(string))); ok {
			t.Errorf("%s wrapper opens under the next epoch's AAD", w["kind"])
		}
	}
}

func TestOutboxIndependently(t *testing.T) {
	d := load(t, "outbox-v1.json")
	in := d["inputs"].(doc)
	bank := ed25519.NewKeyFromSeed(hx(t, s(in, "bank_seed_hex"))).Public().(ed25519.PublicKey)
	bridge := ed25519.NewKeyFromSeed(hx(t, s(in, "bridge_seed_hex"))).Public().(ed25519.PublicKey)
	if bytes.Equal(bridge, bank) {
		t.Fatal("bridge and bank-data keys are the same")
	}
	for _, x := range d["manifests"].([]any) {
		m := x.(doc)
		if m["name"] == "H" {
			// Signed with the bridge key: it verifies with that key only, and the phone must refuse it.
			var o struct{ Body, Signature string }
			if err := json.Unmarshal([]byte(m["envelope"].(string)), &o); err != nil {
				t.Fatal(err)
			}
			msg := append([]byte("LNBRIDGE-SIGNED-v1"), b64(t, o.Body)...)
			if ed25519.Verify(bank, msg, b64(t, o.Signature)) || !ed25519.Verify(bridge, msg, b64(t, o.Signature)) {
				t.Error("H must verify with the bridge key and not the bank-data key")
			}
			continue
		}
		if string(verifyEnvelope(t, bank, m["envelope"].(string))) != m["inner"].(string) {
			t.Errorf("%s inner", m["name"])
		}
	}
}
