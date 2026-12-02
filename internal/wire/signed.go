package wire

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"math/big"
)

// Name is a named reader error (spec/conventions.md, section 9). Only HTTP error codes travel on the
// wire; names are for logs and tests.
type Name string

func (n Name) Error() string { return string(n) }

// Errors of a signed-document reader, in the order its checks run (spec/conventions.md, section 5).
const (
	ErrSignedMalformed    Name = "signed.malformed"
	ErrSignedBadSignature Name = "signed.bad_signature"
	ErrSignedWrongKind    Name = "signed.wrong_kind"
)

// Domain strings Bridge adds (spec/conventions.md, section 7).
const (
	DomainPairConfirm = "LNBRIDGE-PAIR-CONFIRM-v1"
	DomainSigned      = "LNBRIDGE-SIGNED-v1"
	DomainPhoneSig    = "LNBRIDGE-PHONE-SIG-v1"
	DomainRecovery    = "LNBRIDGE-RECOVERY-CHECK-v1"
)

// MaxSignedDocument caps a signed document.
const MaxSignedDocument = 128 << 10

// Sign wraps a canonical inner document as a signed document.
func Sign(key ed25519.PrivateKey, inner []byte) []byte {
	sig := ed25519.Sign(key, append([]byte(DomainSigned), inner...))
	return MustMarshal(Object{"body": B64(inner), "signature": B64(sig)})
}

// OpenSigned runs the four checks of spec/conventions.md, section 5, in order, and returns the inner
// document and its bytes. Nothing in the body is read before the signature verifies.
func OpenSigned(pinned ed25519.PublicKey, doc []byte, kind string) (Object, []byte, error) {
	o, err := Parse(doc, MaxSignedDocument)
	if err != nil || !o.Exact("body", "signature") {
		return nil, nil, ErrSignedMalformed
	}
	bodyText, ok1 := o.Str("body")
	sigText, ok2 := o.Str("signature")
	if !ok1 || !ok2 {
		return nil, nil, ErrSignedMalformed
	}
	inner, err := UnB64Any(bodyText)
	if err != nil || len(inner) == 0 {
		return nil, nil, ErrSignedMalformed
	}
	sig, err := UnB64(sigText, ed25519.SignatureSize)
	if err != nil || len(pinned) != ed25519.PublicKeySize {
		return nil, nil, ErrSignedBadSignature
	}
	if !ed25519.Verify(pinned, append([]byte(DomainSigned), inner...), sig) {
		return nil, nil, ErrSignedBadSignature
	}
	in, err := Parse(inner, MaxSignedDocument)
	if err != nil {
		return nil, nil, ErrSignedMalformed
	}
	k, _ := in.Str("kind")
	v, ok := in.Int("v")
	if k != kind || !ok || v != 1 {
		return nil, nil, ErrSignedWrongKind
	}
	return in, inner, nil
}

// Operations a phone signs (spec/conventions.md, section 6).
const (
	OpSync   = "sync"
	OpAck    = "ack"
	OpReject = "reject"
)

// PhoneMessage is the byte string the phone signs for a request that changes something.
func PhoneMessage(op, connectorID, recipientID, idempotencyKey string, body []byte) []byte {
	m := append([]byte(DomainPhoneSig), FrameText(op, connectorID, recipientID, idempotencyKey)...)
	return append(m, Frame(SHA256(body))...)
}

// VerifyPhone checks an ECDSA P-256 SHA-256 signature given as exactly 64 raw bytes r || s. Both s and
// n - s verify; DER and any other length are refused.
func VerifyPhone(pub65, message, sig []byte) bool {
	if len(sig) != 64 {
		return false
	}
	k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pub65)
	if err != nil {
		return false
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	h := sha256.Sum256(message)
	return ecdsa.Verify(k, h[:], r, s)
}
