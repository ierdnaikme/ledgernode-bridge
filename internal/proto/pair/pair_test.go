package pair

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/vectors"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

func fixtures(t *testing.T) (vectors.Doc, any, QR, Phone) {
	t.Helper()
	d := vectors.Load(t, "pairing-v1.json")
	in := vectors.Get(t, d, "inputs")
	q := QR{
		BridgeKey: ed25519.NewKeyFromSeed(vectors.Hex(t, in, "bridge_seed_hex")).Public().(ed25519.PublicKey),
		Origin:    vectors.S(t, in, "origin"),
		Secret:    vectors.B64(t, in, "pairing_secret"),
	}
	p := Phone{
		InstallationID: vectors.S(t, in, "installation_id"),
		RecipientKey:   vectors.S(t, in, "phone_recipient_public_key"),
		SigningKey:     vectors.S(t, in, "phone_signing_public_key"),
	}
	return d, in, q, p
}

func TestQRText(t *testing.T) {
	d, _, q, _ := fixtures(t)
	text, err := q.Text()
	if err != nil || string(text) != vectors.S(t, d, "qr", "text") {
		t.Fatalf("QR text differs: %s (%v)", text, err)
	}
	if len(text) != 168+len(q.Origin) {
		t.Fatalf("QR is %d bytes", len(text))
	}
	long := q
	long.Origin = vectors.S(t, d, "qr", "longest_origin")
	lt, err := long.Text()
	if err != nil || len(lt) != MaxQRText {
		t.Fatalf("longest origin: %d bytes (%v)", len(lt), err)
	}
	long.Origin += "x"
	if _, err := long.Text(); err == nil {
		t.Fatal("an origin one character too long was accepted")
	}
	for _, bad := range []string{"http://bridge.example.com", "https://Bridge.example.com", "https://bridge.example.com:443", "https://bridge.example.com/", "https://localhost", "https://bridge.example.com."} {
		q2 := q
		q2.Origin = bad
		if _, err := q2.Text(); err == nil {
			t.Errorf("origin %q accepted", bad)
		}
	}
}

func TestMACAndRequest(t *testing.T) {
	d, _, q, p := fixtures(t)
	c := vectors.Get(t, d, "confirmation")
	if hex.EncodeToString(MACInput(q, p)) != vectors.S(t, c, "mac_input_hex") {
		t.Fatal("MAC input differs")
	}
	if !bytes.Contains(MACInput(q, p), vectors.Hex(t, c, "canonical_qr_hex")) || !bytes.Contains(MACInput(q, p), vectors.Hex(t, c, "canonical_phone_hex")) {
		t.Fatal("framings differ")
	}
	if wire.B64(MAC(q, p)) != vectors.S(t, c, "confirmation_mac") {
		t.Fatal("MAC differs")
	}
	body := []byte(vectors.S(t, d, "complete", "body"))
	if wire.B64(wire.SHA256(body)) != vectors.S(t, d, "complete", "body_sha256") {
		t.Fatal("body digest differs")
	}
	got, err := CheckRequest(q, body)
	if err != nil || got != p {
		t.Fatalf("control request refused: %v", err)
	}
	rej := vectors.L(t, d, "complete", "rejections")
	if len(rej) != 8 {
		t.Fatalf("%d rejections", len(rej))
	}
	for _, r := range rej {
		want := ErrInvalid
		if r["error"] == "pairing_refused" {
			want = ErrRefused
		}
		if _, err := CheckRequest(q, []byte(r["body"].(string))); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %s", r["name"], err, want)
		}
	}
}

type fixedReader struct{ b []byte }

func (r *fixedReader) Read(p []byte) (int, error) {
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

func TestEnrollmentAndAnswer(t *testing.T) {
	d, in, _, p := fixtures(t)
	conn, _ := wire.ParseUUID(vectors.S(t, in, "connector_id"))
	recip, _ := wire.ParseUUID(vectors.S(t, in, "recipient_id"))
	slot, _ := wire.ParseUUID(vectors.S(t, in, "unlock_slot_id"))
	epoch := vectors.N(t, in, "storage_key_epoch")
	cred := vectors.B64(t, in, "device_unlock_credential")

	aad := EnrollmentAAD(conn, recip, slot, p.RecipientKeyBytes(), epoch)
	if hex.EncodeToString(aad) != vectors.S(t, d, "enrollment", "aad_hex") || len(aad) != EnrollmentAADSize {
		t.Fatal("enrollment AAD differs")
	}
	if pt := EnrollmentPlaintext(cred); string(pt) != vectors.S(t, d, "enrollment", "plaintext") || len(pt) != EnrollmentPlainSize {
		t.Fatal("enrollment plaintext differs")
	}
	enc, ct, err := SealEnrollment(&fixedReader{vectors.Hex(t, in, "enrollment_hpke_randomness_hex")}, cred, p.RecipientKeyBytes(), aad)
	if err != nil {
		t.Fatal(err)
	}
	if wire.B64(enc) != vectors.S(t, d, "enrollment", "encapsulated_key") || wire.B64(ct) != vectors.S(t, d, "enrollment", "ciphertext") || len(ct) != EnrollmentCTSize {
		t.Fatal("enrollment differs")
	}
	if _, _, err := SealEnrollment(&fixedReader{}, make([]byte, 32), p.RecipientKeyBytes(), aad); err == nil {
		t.Fatal("a zero credential was sealed")
	}

	bank := ed25519.NewKeyFromSeed(vectors.Hex(t, in, "bank_seed_hex")).Public().(ed25519.PublicKey)
	a := Answer{
		BankKey: bank, ConnectorID: conn, EnrollmentEnc: enc, EnrollmentCT: ct, RecipientID: recip,
		RequestSHA256: wire.SHA256([]byte(vectors.S(t, d, "complete", "body"))), Epoch: epoch,
		Token: vectors.B64(t, in, "device_token"), SlotID: slot,
	}
	if string(a.Inner()) != vectors.S(t, d, "answer", "inner") {
		t.Fatalf("answer inner differs:\n%s", a.Inner())
	}
	if string(a.Signed(ed25519.NewKeyFromSeed(vectors.Hex(t, in, "bridge_seed_hex")))) != vectors.S(t, d, "answer", "envelope") {
		t.Fatal("signed answer differs")
	}
}
