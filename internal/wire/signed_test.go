package wire

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/vectors"
)

func seedKey(t *testing.T, d any, path ...any) ed25519.PublicKey {
	t.Helper()
	return ed25519.NewKeyFromSeed(vectors.Hex(t, d, path...)).Public().(ed25519.PublicKey)
}

func TestSignedPairingAnswer(t *testing.T) {
	d := vectors.Load(t, "pairing-v1.json")
	bridge := seedKey(t, d, "inputs", "bridge_seed_hex")
	_, inner, err := OpenSigned(bridge, []byte(vectors.S(t, d, "answer", "envelope")), "pair_answer")
	if err != nil {
		t.Fatalf("control answer refused: %v", err)
	}
	if string(inner) != vectors.S(t, d, "answer", "inner") {
		t.Fatal("inner bytes differ")
	}
	if got := Sign(ed25519.NewKeyFromSeed(vectors.Hex(t, d, "inputs", "bridge_seed_hex")), inner); string(got) != vectors.S(t, d, "answer", "envelope") {
		t.Fatal("signing the inner document again gives other bytes")
	}
	n := 0
	for _, r := range vectors.L(t, d, "answer", "rejections") {
		want, _ := r["error"].(string)
		if len(want) < 7 || want[:7] != "signed." {
			continue // later checks belong to the pairing reader
		}
		n++
		_, _, err := OpenSigned(bridge, []byte(r["envelope"].(string)), "pair_answer")
		if !errors.Is(err, Name(want)) {
			t.Errorf("%s: got %v, want %s", r["name"], err, want)
		}
	}
	if n != 5 {
		t.Fatalf("%d signed-layer rejections, want 5", n)
	}
}

func TestManifestSignedWithBridgeKey(t *testing.T) {
	d := vectors.Load(t, "outbox-v1.json")
	bank := seedKey(t, d, "inputs", "bank_seed_hex")
	for _, m := range vectors.L(t, d, "manifests") {
		_, _, err := OpenSigned(bank, []byte(m["envelope"].(string)), "manifest")
		if m["name"] == "H" {
			if !errors.Is(err, ErrSignedBadSignature) {
				t.Errorf("manifest signed with the bridge key: got %v", err)
			}
		} else if err != nil {
			t.Errorf("manifest %s: %v", m["name"], err)
		}
	}
}

func TestPhoneSignature(t *testing.T) {
	d := vectors.Load(t, "sync-v1.json")
	in := vectors.Get(t, d, "inputs")
	pub := vectors.B64(t, in, "phone_signing_public_key")
	msg := PhoneMessage(OpSync, vectors.S(t, in, "connector_id"), vectors.S(t, in, "recipient_id"),
		vectors.S(t, in, "idempotency_key"), []byte(vectors.S(t, d, "body", "text")))
	if !bytes.Equal(msg, vectors.Hex(t, d, "signature", "message_hex")) {
		t.Fatal("message differs")
	}
	for _, f := range []string{"signature", "signature_high_s"} {
		if !VerifyPhone(pub, msg, vectors.B64(t, d, "signature", f)) {
			t.Errorf("%s does not verify", f)
		}
	}
	rej := vectors.L(t, d, "signature", "rejections")
	if len(rej) != 5 {
		t.Fatalf("%d rejections", len(rej))
	}
	for _, r := range rej {
		m, _ := hex.DecodeString(r["message_hex"].(string))
		sig, err := UnB64Any(r["signature"].(string))
		if err != nil {
			t.Fatal(err)
		}
		if VerifyPhone(pub, m, sig) {
			t.Errorf("%s verified", r["name"])
		}
	}
}
