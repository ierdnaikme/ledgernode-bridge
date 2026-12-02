package specvec

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
	"math/big"
)

// Errors a reader of a signed document reports, in the order its checks run.
var (
	ErrSigMalformed = errors.New("signed.malformed")
	ErrSigBad       = errors.New("signed.bad_signature")
	ErrSigKind      = errors.New("signed.wrong_kind")
)

// MaxSignedDocument caps a signed document's bytes; the inner document is capped by the route.
const MaxSignedDocument = 128 << 10

// SignDocument wraps a canonical inner document: signature = Ed25519(key, DomainSigned || inner).
func SignDocument(k ed25519.PrivateKey, inner []byte) []byte {
	sig := ed25519.Sign(k, append([]byte(DomainSigned), inner...))
	return Canon(Obj{"body": B64(inner), "signature": B64(sig)})
}

// OpenDocument checks the outer document and the signature with the pinned key, then the inner
// document's form, kind and version. Nothing inside may be read before the signature is checked.
func OpenDocument(pinned []byte, b []byte, kind string) (Obj, []byte, error) {
	o, err := ParseCanonical(b, MaxSignedDocument)
	if err != nil || !Members(o, "body", "signature") {
		return nil, nil, ErrSigMalformed
	}
	body, _ := Str(o, "body")
	sigText, _ := Str(o, "signature")
	inner, ok := UnB64Any(body)
	if !ok || len(inner) == 0 {
		return nil, nil, ErrSigMalformed
	}
	sig, ok := UnB64(sigText, 64)
	if !ok || len(pinned) != ed25519.PublicKeySize {
		return nil, nil, ErrSigBad
	}
	if !ed25519.Verify(ed25519.PublicKey(pinned), append([]byte(DomainSigned), inner...), sig) {
		return nil, nil, ErrSigBad
	}
	in, err := ParseCanonical(inner, MaxSignedDocument)
	if err != nil {
		return nil, nil, ErrSigMalformed
	}
	if k, _ := Str(in, "kind"); k != kind {
		return nil, nil, ErrSigKind
	}
	if v, ok := Int(in, "v"); !ok || v != 1 {
		return nil, nil, ErrSigKind
	}
	return in, inner, nil
}

// PhoneMessage is the exact byte string a phone signs for a request that changes something.
//
//	DomainPhoneSig || frame(op) || frame(connector_id) || frame(recipient_id)
//	               || frame(idempotency_key or empty) || frame(SHA-256(body))
func PhoneMessage(op, connectorID, recipientID, idempotencyKey string, body []byte) []byte {
	m := []byte(DomainPhoneSig)
	m = append(m, FrameText(op, connectorID, recipientID, idempotencyKey)...)
	return append(m, Frame(SHA256(body))...)
}

// PhoneSign is ECDSA P-256 with SHA-256 over the message, as raw r || s. Go's nil random source gives
// RFC 6979 deterministic signatures, so the vectors are reproducible; the phone's are randomized.
func PhoneSign(priv32 []byte, message []byte) []byte {
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), priv32)
	if err != nil {
		panic(err)
	}
	h := sha256.Sum256(message)
	der, err := k.Sign(nil, h[:], crypto.SHA256)
	if err != nil {
		panic(err)
	}
	r, s, ok := parseDER(der)
	if !ok {
		panic("der")
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out
}

// PhoneSignDER is the same signature in ASN.1 DER, which a reader must refuse.
func PhoneSignDER(priv32 []byte, message []byte) []byte {
	k, _ := ecdsa.ParseRawPrivateKey(elliptic.P256(), priv32)
	h := sha256.Sum256(message)
	der, _ := k.Sign(nil, h[:], crypto.SHA256)
	return der
}

// PhoneVerify accepts exactly 64 raw bytes r || s with 1 <= r, s < n. Both s and n - s verify.
func PhoneVerify(pub65 []byte, message, sig []byte) bool {
	if len(sig) != 64 {
		return false
	}
	k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pub65)
	if err != nil {
		return false
	}
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	h := sha256.Sum256(message)
	return ecdsa.Verify(k, h[:], r, s)
}

// PublicP256 returns the 65-byte public key of a raw private scalar.
func PublicP256(priv32 []byte) []byte {
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), priv32)
	if err != nil {
		panic(err)
	}
	b, err := k.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	return b
}

func parseDER(der []byte) (*big.Int, *big.Int, bool) {
	// SEQUENCE { INTEGER r, INTEGER s }, short lengths only (P-256).
	if len(der) < 8 || der[0] != 0x30 || int(der[1]) != len(der)-2 {
		return nil, nil, false
	}
	rest := der[2:]
	read := func() (*big.Int, bool) {
		if len(rest) < 2 || rest[0] != 0x02 {
			return nil, false
		}
		n := int(rest[1])
		if len(rest) < 2+n {
			return nil, false
		}
		v := new(big.Int).SetBytes(rest[2 : 2+n])
		rest = rest[2+n:]
		return v, true
	}
	r, ok1 := read()
	s, ok2 := read()
	return r, s, ok1 && ok2 && len(rest) == 0
}

// HighS returns the other valid signature (r, n - s), which a reader also accepts.
func HighS(sig []byte) []byte {
	n := elliptic.P256().Params().N
	s := new(big.Int).SetBytes(sig[32:])
	out := append([]byte(nil), sig...)
	new(big.Int).Sub(n, s).FillBytes(out[32:])
	return out
}
