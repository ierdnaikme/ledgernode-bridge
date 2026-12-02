// Package pair is Bridge's side of pairing (spec/pairing.md): the QR document, the pairing request
// and its confirmation MAC, the enrollment, and the signed pairing answer. The phone's readers are not
// here.
package pair

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"strings"

	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Pairing constants.
const (
	Protocol       = "lnbridge-pair"
	KindAnswer     = "pair_answer"
	MaxQRText      = 331
	MaxOriginLen   = MaxQRText - 168
	MaxRequestBody = 2048
	SecretSize     = 32

	// Inherited unchanged from ln-pair version 2.
	infoEnrollment      = "ln-pair-unlock-enrollment-v1"
	domainEnrollmentAAD = "LNPAIR-UNLOCK-ENROLLMENT-AAD-v1"
	EnrollmentAADSize   = 119
	EnrollmentPlainSize = 80
	EnrollmentCTSize    = 96
)

// Errors of Bridge's checks, named for logs and tests. The HTTP answers are in the api package.
const (
	ErrBadOrigin     wire.Name = "pair.bad_origin"
	ErrInvalid       wire.Name = "pair.invalid_request"  // 400 invalid_request
	ErrRefused       wire.Name = "pair.pairing_refused"  // 401 pairing_refused
	ErrEnrollmentArg wire.Name = "pair.enrollment_input" // a programming error
)

// ValidOrigin: https:// and a lowercase DNS name, at most 163 characters in all.
func ValidOrigin(origin string) bool {
	host, ok := strings.CutPrefix(origin, "https://")
	return ok && len(origin) <= MaxOriginLen && wire.ValidDNSName(host)
}

// QR is what `lnbridge pair` shows.
type QR struct {
	BridgeKey ed25519.PublicKey
	Origin    string
	Secret    []byte // 32 bytes, in vault process memory only
}

// Text is the canonical QR document, at most 331 bytes.
func (q QR) Text() ([]byte, error) {
	if !ValidOrigin(q.Origin) || len(q.BridgeKey) != ed25519.PublicKeySize || len(q.Secret) != SecretSize || wire.IsZero(q.Secret) {
		return nil, ErrBadOrigin
	}
	return wire.Marshal(wire.Object{
		"bridge_key": wire.B64(q.BridgeKey), "origin": q.Origin, "pairing_secret": wire.B64(q.Secret),
		"protocol": Protocol, "v": 1,
	})
}

// Phone is the phone's part of a pairing request, as the text it carries.
type Phone struct {
	InstallationID string
	RecipientKey   string // P-256, base64url
	SigningKey     string // P-256, base64url
}

// RecipientKeyBytes and SigningKeyBytes return the decoded keys of a checked request.
func (p Phone) RecipientKeyBytes() []byte { b, _ := wire.UnB64(p.RecipientKey, 65); return b }

// SigningKeyBytes returns the decoded signing key.
func (p Phone) SigningKeyBytes() []byte { b, _ := wire.UnB64(p.SigningKey, 65); return b }

// MACInput is the confirmation MAC's input (spec/pairing.md, section 4).
func MACInput(q QR, p Phone) []byte {
	cq := wire.FrameText("1", Protocol, q.Origin, wire.B64(q.BridgeKey))
	cp := wire.FrameText("1", Protocol, p.InstallationID, p.SigningKey, p.RecipientKey)
	out := append([]byte(wire.DomainPairConfirm), wire.Frame(cq)...)
	return append(out, wire.Frame(cp)...)
}

// MAC is HMAC-SHA256 keyed with the raw pairing secret.
func MAC(q QR, p Phone) []byte {
	m := hmac.New(sha256.New, q.Secret)
	m.Write(MACInput(q, p))
	return m.Sum(nil)
}

// CheckRequest checks a pairing request body while a pairing secret is held: its form first
// (ErrInvalid), then the MAC in constant time (ErrRefused).
func CheckRequest(q QR, body []byte) (Phone, error) {
	if len(body) > MaxRequestBody {
		return Phone{}, ErrInvalid
	}
	o, err := wire.Parse(body, MaxRequestBody)
	if err != nil || !o.Exact("confirmation_mac", "phone") {
		return Phone{}, ErrInvalid
	}
	macText, _ := o.Str("confirmation_mac")
	mac, err := wire.UnB64(macText, 32)
	if err != nil {
		return Phone{}, ErrInvalid
	}
	ph, ok := o.Obj("phone")
	if !ok || !ph.Exact("installation_id", "phone_recipient_public_key", "phone_signing_public_key", "protocol", "v") {
		return Phone{}, ErrInvalid
	}
	proto, _ := ph.Str("protocol")
	v, okV := ph.Int("v")
	var p Phone
	p.InstallationID, _ = ph.Str("installation_id")
	p.RecipientKey, _ = ph.Str("phone_recipient_public_key")
	p.SigningKey, _ = ph.Str("phone_signing_public_key")
	_, errR := wire.ParseP256(p.RecipientKey)
	_, errS := wire.ParseP256(p.SigningKey)
	if proto != Protocol || !okV || v != 1 || !wire.ValidUUID(p.InstallationID) || errR != nil || errS != nil ||
		p.RecipientKey == p.SigningKey {
		return Phone{}, ErrInvalid
	}
	if !hmac.Equal(mac, MAC(q, p)) {
		return Phone{}, ErrRefused
	}
	return p, nil
}

// EnrollmentAAD is the 119-byte AAD of the enrollment.
func EnrollmentAAD(connectorID, recipientID, slotID wire.UUID, recipientKey []byte, epoch uint64) []byte {
	a := make([]byte, 0, EnrollmentAADSize)
	a = append(a, domainEnrollmentAAD...)
	a = append(a, connectorID[:]...)
	a = append(a, recipientID[:]...)
	a = append(a, slotID[:]...)
	a = append(a, wire.KeyID(recipientKey)...)
	return binary.BigEndian.AppendUint64(a, epoch)
}

// EnrollmentPlaintext is the 80-byte plaintext.
func EnrollmentPlaintext(credential []byte) []byte {
	return []byte(`{"v":1,"device_unlock_credential":"` + wire.B64(credential) + `"}`)
}

// SealEnrollment seals the device unlock credential to the phone's recipient key.
func SealEnrollment(rnd io.Reader, credential, recipientKey, aad []byte) (enc, ct []byte, err error) {
	if len(credential) != 32 || wire.IsZero(credential) || len(aad) != EnrollmentAADSize {
		return nil, nil, ErrEnrollmentArg
	}
	p := EnrollmentPlaintext(credential)
	defer wire.Wipe(p)
	return wire.Seal(rnd, recipientKey, infoEnrollment, aad, p)
}

// Answer is the content of the signed pairing answer.
type Answer struct {
	BankKey       ed25519.PublicKey
	ConnectorID   wire.UUID
	EnrollmentEnc []byte
	EnrollmentCT  []byte
	RecipientID   wire.UUID
	RequestSHA256 []byte
	Epoch         uint64
	Token         []byte
	SlotID        wire.UUID
}

// Inner is the answer's canonical inner document.
func (a Answer) Inner() []byte {
	return wire.MustMarshal(wire.Object{
		"bank_key": wire.B64(a.BankKey), "connector_id": a.ConnectorID.String(),
		"enrollment_ciphertext": wire.B64(a.EnrollmentCT), "enrollment_encapsulated_key": wire.B64(a.EnrollmentEnc),
		"kind": KindAnswer, "recipient_id": a.RecipientID.String(), "request_sha256": wire.B64(a.RequestSHA256),
		"storage_key_epoch": a.Epoch, "token": wire.B64(a.Token), "unlock_slot_id": a.SlotID.String(), "v": 1,
	})
}

// Signed is the signed pairing answer.
func (a Answer) Signed(bridgeKey ed25519.PrivateKey) []byte { return wire.Sign(bridgeKey, a.Inner()) }
