package unlock

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/vectors"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// vectorChallenge rebuilds the vector's challenge from its fixed key and the ids in its document.
func vectorChallenge(t *testing.T, d vectors.Doc) *Challenge {
	t.Helper()
	in := vectors.Get(t, d, "inputs")
	o, err := wire.ParseOrdered([]byte(vectors.S(t, d, "challenge", "doc")), MaxChallengeDoc, challengeKeys)
	if err != nil {
		t.Fatal(err)
	}
	b := func(k string) []byte {
		s, _ := o.Str(k)
		v, err := wire.UnB64(s, 32)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	exp, _ := o.Str("expires_at")
	at, err := wire.ParseTime(exp)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ChallengeWithKey(vectors.Hex(t, in, "challenge_private_hex"), Challenge{
		ConnectorID: uuid(t, vectors.S(t, in, "connector_id")), RecipientID: uuid(t, vectors.S(t, in, "recipient_id")),
		SlotID: uuid(t, vectors.S(t, in, "unlock_slot_id")), Epoch: vectors.N(t, in, "storage_key_epoch"),
		BootID: b("boot_id"), ChallengeID: b("challenge_id"), Nonce: b("challenge"), ExpiresAt: at,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestChallengeAndSignedAnswer(t *testing.T) {
	d := vectors.Load(t, "sync-v1.json")
	c := vectorChallenge(t, d)
	if string(c.Doc()) != vectors.S(t, d, "challenge", "doc") {
		t.Fatalf("challenge document differs:\n%s", c.Doc())
	}
	if len(c.Doc()) > MaxChallengeDoc {
		t.Fatal("challenge above 1024 bytes")
	}
	key := ed25519.NewKeyFromSeed(vectors.Hex(t, d, "inputs", "bridge_seed_hex"))
	env := c.Signed(key)
	if string(env) != vectors.S(t, d, "challenge", "envelope") {
		t.Fatal("signed challenge differs")
	}
	if !bytes.Equal(c.Signed(key), env) {
		t.Fatal("a second read of one challenge gave other bytes")
	}
	if _, inner, err := wire.OpenSigned(key.Public().(ed25519.PublicKey), env, KindChallenge); err != nil || string(inner) != vectors.S(t, d, "challenge", "inner") {
		t.Fatalf("inner: %v", err)
	}
}

func TestSealedRequest(t *testing.T) {
	d := vectors.Load(t, "sync-v1.json")
	c := vectorChallenge(t, d)
	aad := c.AAD()
	if len(aad) != UnsealAADSize || hex.EncodeToString(aad) != vectors.S(t, d, "request", "aad_hex") {
		t.Fatal("AAD differs")
	}
	r, err := ParseRequest([]byte(vectors.S(t, d, "request", "doc")))
	if err != nil {
		t.Fatal(err)
	}
	if wire.B64(r.Enc) != vectors.S(t, d, "request", "encapsulated_key") || wire.B64(r.CT) != vectors.S(t, d, "request", "ciphertext") {
		t.Fatal("request values differ")
	}
	cred, err := c.OpenCredential(r)
	if err != nil {
		t.Fatalf("control request does not open: %v", err)
	}
	if wire.B64(cred) != vectors.S(t, d, "inputs", "device_unlock_credential") {
		t.Fatal("credential differs")
	}
	if p := vectors.S(t, d, "request", "plaintext"); len(p) != UnsealPlainSize {
		t.Fatalf("plaintext is %d bytes", len(p))
	}

	// Sealing each refused plaintext to the challenge key: none may open a slot.
	rej := vectors.L(t, d, "request", "plaintext_rejections")
	if len(rej) != 5 {
		t.Fatalf("%d plaintext rejections", len(rej))
	}
	for _, x := range rej {
		enc, ct, err := wire.Seal(bytes.NewReader(vectors.Hex(t, d, "inputs", "request_hpke_randomness_hex")), c.PublicKey, infoUnsealReq, aad, []byte(x["plaintext"].(string)))
		if err != nil {
			t.Fatal(err)
		}
		bad := *r
		bad.Enc, bad.CT = enc, ct
		if _, err := c.OpenCredential(&bad); !errors.Is(err, ErrRequestOpen) {
			t.Errorf("%s: %v", x["name"], err)
		}
		if _, err := ParseUnsealPlaintext([]byte(x["plaintext"].(string))); err == nil {
			t.Errorf("%s: plaintext accepted", x["name"])
		}
	}

	// A request whose cleartext differs from the challenge's opens nothing.
	other := *r
	other.Epoch++
	if _, err := c.OpenCredential(&other); !errors.Is(err, ErrRequestMismatch) {
		t.Errorf("another epoch: %v", err)
	}
}

func TestSyncBody(t *testing.T) {
	d := vectors.Load(t, "sync-v1.json")
	b, err := ParseSyncBody([]byte(vectors.S(t, d, "body", "text")))
	if err != nil {
		t.Fatalf("control body refused: %v", err)
	}
	if b.AppVersion != vectors.S(t, d, "inputs", "app_version") || string(b.RequestDoc) != vectors.S(t, d, "request", "doc") {
		t.Fatal("body values differ")
	}
	if hex.EncodeToString(wire.SHA256([]byte(vectors.S(t, d, "body", "text")))) != hex.EncodeToString(vectors.B64(t, d, "body", "sha256")) {
		t.Fatal("body digest differs")
	}
	rej := vectors.L(t, d, "body", "rejections")
	if len(rej) != 5 {
		t.Fatalf("%d body rejections", len(rej))
	}
	for _, x := range rej {
		if _, err := ParseSyncBody([]byte(x["body"].(string))); !errors.Is(err, ErrBodyInvalid) {
			t.Errorf("%s accepted", x["name"])
		}
	}
}

func TestNewChallengeRoundTrip(t *testing.T) {
	c, err := NewChallenge(randReader{}, wire.NewUUID(), wire.NewUUID(), wire.NewUUID(), 7, nowForTest)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Doc()) > MaxChallengeDoc || !c.ExpiresAt.Equal(nowForTest.Add(ChallengeLife)) {
		t.Fatal("challenge size or life")
	}
	if c.Expired(nowForTest.Add(89e9)) || !c.Expired(nowForTest.Add(ChallengeLife)) {
		t.Fatal("expiry")
	}
}
