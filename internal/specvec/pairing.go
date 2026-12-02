package specvec

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
)

// Pairing constants.
const (
	ProtocolPair = "lnbridge-pair"
	MaxQRText    = 331
	MaxComplete  = 2048
	KindPair     = "pair_answer"

	// Inherited from ln-pair version 2, unchanged.
	InfoEnrollment      = "ln-pair-unlock-enrollment-v1"
	DomainEnrollmentAAD = "LNPAIR-UNLOCK-ENROLLMENT-AAD-v1"
)

// Errors the phone reports for a QR or pasted text, in the order its checks run.
var (
	ErrQRTooLong     = errors.New("pair.too_long")
	ErrQRMalformed   = errors.New("pair.malformed")
	ErrQRUnsupported = errors.New("pair.unsupported")
	ErrQRBadKey      = errors.New("pair.bad_bridge_key")
	ErrQRBadOrigin   = errors.New("pair.bad_origin")
	ErrQRBadSecret   = errors.New("pair.bad_secret")
)

// Errors the phone reports for a pairing answer, after the signed-document errors.
var (
	ErrAnswerMalformed = errors.New("answer.malformed")
	ErrAnswerRequest   = errors.New("answer.request_mismatch")
	ErrEnrollment      = errors.New("answer.enrollment_invalid")
)

// QR is what `lnbridge pair` shows.
type QR struct {
	BridgeKey     string // Ed25519 public key
	Origin        string // the phone API
	PairingSecret string // 32 bytes, never sent anywhere
}

// Text is the canonical document, the same in the QR and on the line under it.
func (q QR) Text() []byte {
	return Canon(Obj{"bridge_key": q.BridgeKey, "origin": q.Origin, "pairing_secret": q.PairingSecret,
		"protocol": ProtocolPair, "v": 1})
}

// StripWhite removes every space, tab, CR and LF. The phone does this to pasted text before it
// parses, because a copy from a terminal can pick up line breaks.
func StripWhite(s string) string {
	return strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "").Replace(s)
}

// ParseQR is the phone's reader for a scanned or pasted text (after StripWhite).
func ParseQR(text []byte) (QR, error) {
	if len(text) > MaxQRText {
		return QR{}, ErrQRTooLong
	}
	o, err := ParseCanonical(text, MaxQRText)
	if err != nil || !Members(o, "bridge_key", "origin", "pairing_secret", "protocol", "v") {
		return QR{}, ErrQRMalformed
	}
	p, ok1 := Str(o, "protocol")
	v, ok2 := Int(o, "v")
	if !ok1 || !ok2 || p != ProtocolPair || v != 1 {
		return QR{}, ErrQRUnsupported
	}
	bk, _ := Str(o, "bridge_key")
	if _, ok := UnB64(bk, 32); !ok {
		return QR{}, ErrQRBadKey
	}
	origin, _ := Str(o, "origin")
	if !ValidPhoneOrigin(origin) {
		return QR{}, ErrQRBadOrigin
	}
	sec, _ := Str(o, "pairing_secret")
	if b, ok := UnB64(sec, 32); !ok || allZero(b) {
		return QR{}, ErrQRBadSecret
	}
	return QR{BridgeKey: bk, Origin: origin, PairingSecret: sec}, nil
}

// Phone is the phone's part of the pairing request.
type Phone struct {
	InstallationID string
	RecipientKey   string // P-256, opens the enrollment and every batch
	SigningKey     string // P-256, signs requests that change something
}

func (p Phone) obj() Obj {
	return Obj{"installation_id": p.InstallationID, "phone_recipient_public_key": p.RecipientKey,
		"phone_signing_public_key": p.SigningKey, "protocol": ProtocolPair, "v": 1}
}

// CompleteBody is the body of POST /v1/pair/complete.
func CompleteBody(mac string, p Phone) []byte {
	return Canon(Obj{"confirmation_mac": mac, "phone": p.obj()})
}

// CanonicalQR and CanonicalPhone are the framed transcripts the MAC covers. The phone's signing key
// comes before its recipient key, as in ln-web; the JSON member order plays no part.
func CanonicalQR(q QR) []byte {
	return FrameText("1", ProtocolPair, q.Origin, q.BridgeKey)
}

func CanonicalPhone(p Phone) []byte {
	return FrameText("1", ProtocolPair, p.InstallationID, p.SigningKey, p.RecipientKey)
}

// MACInput is DomainPairConfirm || frame(canonical QR) || frame(canonical phone).
func MACInput(q QR, p Phone) []byte {
	out := []byte(DomainPairConfirm)
	out = append(out, Frame(CanonicalQR(q))...)
	return append(out, Frame(CanonicalPhone(p))...)
}

// ConfirmationMAC is HMAC-SHA256 keyed with the raw pairing secret.
func ConfirmationMAC(q QR, p Phone) string {
	sec, ok := UnB64(q.PairingSecret, 32)
	if !ok {
		panic("secret")
	}
	m := hmac.New(sha256.New, sec)
	m.Write(MACInput(q, p))
	return B64(m.Sum(nil))
}

// Bridge's answers to a pairing request, as HTTP error codes.
const (
	ErrCodeInvalid = "invalid_request"
	ErrCodeRefused = "pairing_refused"
)

// CheckComplete is what Bridge runs on a pairing request while `lnbridge pair` holds q.
func CheckComplete(q QR, body []byte) (Phone, string) {
	o, err := ParseCanonical(body, MaxComplete)
	if err != nil || !Members(o, "confirmation_mac", "phone") {
		return Phone{}, ErrCodeInvalid
	}
	po, ok := o["phone"].(Obj)
	if !ok || !Members(po, "installation_id", "phone_recipient_public_key", "phone_signing_public_key", "protocol", "v") {
		return Phone{}, ErrCodeInvalid
	}
	mac, _ := Str(o, "confirmation_mac")
	got, ok := UnB64(mac, 32)
	if !ok {
		return Phone{}, ErrCodeInvalid
	}
	pr, _ := Str(po, "protocol")
	v, ok := Int(po, "v")
	if pr != ProtocolPair || !ok || v != 1 {
		return Phone{}, ErrCodeInvalid
	}
	id, _ := Str(po, "installation_id")
	rk, _ := Str(po, "phone_recipient_public_key")
	sk, _ := Str(po, "phone_signing_public_key")
	if !ValidUUID(id) || !ValidP256(rk) || !ValidP256(sk) || rk == sk {
		return Phone{}, ErrCodeInvalid
	}
	p := Phone{InstallationID: id, RecipientKey: rk, SigningKey: sk}
	want, _ := UnB64(ConfirmationMAC(q, p), 32)
	if !hmac.Equal(got, want) {
		return Phone{}, ErrCodeRefused
	}
	return p, ""
}

// Enrollment is the device unlock credential sealed to the phone's recipient key (ln-pair version 2,
// section 7, unchanged).
type Enrollment struct {
	ConnectorID, RecipientID, UnlockSlotID string
	RecipientKey                           []byte // 65 bytes
	Epoch                                  uint64
}

// AAD is the 119-byte enrollment AAD.
func (e Enrollment) AAD() []byte {
	a := []byte(DomainEnrollmentAAD)
	a = append(a, RawUUID(e.ConnectorID)...)
	a = append(a, RawUUID(e.RecipientID)...)
	a = append(a, RawUUID(e.UnlockSlotID)...)
	a = append(a, KeyID(e.RecipientKey)...)
	return binary.BigEndian.AppendUint64(a, e.Epoch)
}

// EnrollmentPlaintext is the exact 80-byte plaintext.
func EnrollmentPlaintext(cred []byte) []byte {
	return []byte(`{"v":1,"device_unlock_credential":"` + B64(cred) + `"}`)
}

// PairAnswer is the inner document Bridge signs with the bridge key.
type PairAnswer struct {
	BankKey, ConnectorID, RecipientID, UnlockSlotID, Token string
	EncapsulatedKey, Ciphertext                            string
	RequestSHA256                                          string
	Epoch                                                  uint64
}

func (a PairAnswer) Inner() []byte {
	return Canon(Obj{"bank_key": a.BankKey, "connector_id": a.ConnectorID, "enrollment_ciphertext": a.Ciphertext,
		"enrollment_encapsulated_key": a.EncapsulatedKey, "kind": KindPair, "recipient_id": a.RecipientID,
		"request_sha256": a.RequestSHA256, "storage_key_epoch": a.Epoch, "token": a.Token,
		"unlock_slot_id": a.UnlockSlotID, "v": 1})
}

// OpenPairAnswer is the phone's reader: the signature with the bridge key from the QR, the inner
// document, the binding to the request it sent, then the enrollment.
func OpenPairAnswer(bridgeKey []byte, envelope []byte, requestBody []byte, recipientPriv []byte) (PairAnswer, []byte, error) {
	in, _, err := OpenDocument(bridgeKey, envelope, KindPair)
	if err != nil {
		return PairAnswer{}, nil, err
	}
	if !Members(in, "bank_key", "connector_id", "enrollment_ciphertext", "enrollment_encapsulated_key", "kind",
		"recipient_id", "request_sha256", "storage_key_epoch", "token", "unlock_slot_id", "v") {
		return PairAnswer{}, nil, ErrAnswerMalformed
	}
	var a PairAnswer
	a.BankKey, _ = Str(in, "bank_key")
	a.ConnectorID, _ = Str(in, "connector_id")
	a.RecipientID, _ = Str(in, "recipient_id")
	a.UnlockSlotID, _ = Str(in, "unlock_slot_id")
	a.Token, _ = Str(in, "token")
	a.EncapsulatedKey, _ = Str(in, "enrollment_encapsulated_key")
	a.Ciphertext, _ = Str(in, "enrollment_ciphertext")
	a.RequestSHA256, _ = Str(in, "request_sha256")
	epoch, okE := Int(in, "storage_key_epoch")
	a.Epoch = epoch
	rs, okR := UnB64(a.RequestSHA256, 32)
	if !okR || !hmac.Equal(rs, SHA256(requestBody)) {
		return a, nil, ErrAnswerRequest
	}
	_, okB := UnB64(a.BankKey, ed25519.PublicKeySize)
	_, okT := UnB64(a.Token, 32)
	enc, okN := UnB64(a.EncapsulatedKey, 65)
	ct, okC := UnB64(a.Ciphertext, 96)
	if !okE || !okB || !okT || !okN || !okC || !ValidUUID(a.ConnectorID) || !ValidUUID(a.RecipientID) ||
		!ValidUUID(a.UnlockSlotID) {
		return a, nil, ErrAnswerMalformed
	}
	e := Enrollment{ConnectorID: a.ConnectorID, RecipientID: a.RecipientID, UnlockSlotID: a.UnlockSlotID,
		RecipientKey: PublicP256(recipientPriv), Epoch: a.Epoch}
	p, ok := Open(recipientPriv, InfoEnrollment, e.AAD(), enc, ct)
	if !ok || len(p) != 80 {
		return a, nil, ErrEnrollment
	}
	cred, ok := UnB64(string(p[35:78]), 32)
	if !ok || string(EnrollmentPlaintext(cred)) != string(p) || allZero(cred) {
		return a, nil, ErrEnrollment
	}
	return a, cred, nil
}
