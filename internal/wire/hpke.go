package wire

import (
	"errors"
	"io"

	"github.com/cloudflare/circl/hpke"
)

// The one HPKE suite every sealed value uses (spec/conventions.md, section 8): Base mode,
// DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM.
var suite = hpke.NewSuite(hpke.KEM_P256_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES256GCM)

// HPKE sizes for this suite.
const (
	EncapsulatedKeySize = 65
	AEADOverhead        = 16
)

// ErrOpen reports a sealed value that does not open.
var ErrOpen = errors.New("wire: sealed value does not open")

// Seal seals plaintext to a P-256 public key. rnd is crypto/rand.Reader except in tests.
func Seal(rnd io.Reader, recipient65 []byte, info string, aad, plaintext []byte) (enc, ct []byte, err error) {
	pub, err := hpke.KEM_P256_HKDF_SHA256.Scheme().UnmarshalBinaryPublicKey(recipient65)
	if err != nil {
		return nil, nil, err
	}
	sender, err := suite.NewSender(pub, []byte(info))
	if err != nil {
		return nil, nil, err
	}
	enc, sealer, err := sender.Setup(rnd)
	if err != nil {
		return nil, nil, err
	}
	ct, err = sealer.Seal(plaintext, aad)
	if err != nil {
		return nil, nil, err
	}
	return enc, ct, nil
}

// Open opens a sealed value with a P-256 private scalar.
func Open(private32 []byte, info string, aad, enc, ct []byte) ([]byte, error) {
	k, err := hpke.KEM_P256_HKDF_SHA256.Scheme().UnmarshalBinaryPrivateKey(private32)
	if err != nil {
		return nil, ErrOpen
	}
	r, err := suite.NewReceiver(k, []byte(info))
	if err != nil {
		return nil, ErrOpen
	}
	o, err := r.Setup(enc)
	if err != nil {
		return nil, ErrOpen
	}
	p, err := o.Open(ct, aad)
	if err != nil {
		return nil, ErrOpen
	}
	return p, nil
}

// DeriveP256 is DHKEM(P-256, HKDF-SHA256).DeriveKeyPair(seed): the 65-byte public key and the
// 32-byte private scalar.
func DeriveP256(seed []byte) (public, private []byte) {
	pub, priv := hpke.KEM_P256_HKDF_SHA256.Scheme().DeriveKeyPair(seed)
	public, _ = pub.MarshalBinary()
	private, _ = priv.MarshalBinary()
	return public, private
}

// Wipe overwrites a secret in memory.
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
