package envelope

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"

	"github.com/cloudflare/circl/hpke"
)

var hpkeSuite = hpke.NewSuite(
	hpke.KEM_P256_HKDF_SHA256,
	hpke.KDF_HKDF_SHA256,
	hpke.AEAD_AES256GCM,
)

var hpkeInfo = []byte("lnx-v1")

// Seal encrypts plaintext to a P-256 recipient, binds the fixed header as AAD, and signs all
// preceding bytes with the connector Ed25519 identity.
func Seal(
	random io.Reader,
	recipientPublicKey []byte,
	signer crypto.Signer,
	metadata Metadata,
	plaintext []byte,
) ([]byte, error) {
	const op = "seal"
	if random == nil {
		random = rand.Reader
	}
	if len(plaintext) > MaxPayloadSize {
		return nil, fail(op, CodePayloadLength, nil)
	}
	if len(recipientPublicKey) != EncapsulatedKeySize {
		return nil, fail(op, CodeRecipientKey, nil)
	}

	recipient, err := hpke.KEM_P256_HKDF_SHA256.Scheme().UnmarshalBinaryPublicKey(recipientPublicKey)
	if err != nil {
		return nil, fail(op, CodeRecipientKey, err)
	}
	signingPublicKey, ok := signer.Public().(ed25519.PublicKey)
	if !ok || len(signingPublicKey) != ed25519.PublicKeySize {
		return nil, fail(op, CodeSigningKey, nil)
	}

	header := Header{
		ConnectorID:     metadata.ConnectorID,
		RecipientKeyID:  sha256.Sum256(recipientPublicKey),
		SigningKeyID:    sha256.Sum256(signingPublicKey),
		ExportID:        metadata.ExportID,
		CreatedAt:       metadata.CreatedAt,
		ExpiresAt:       metadata.ExpiresAt,
		PayloadSize:     uint64(len(plaintext)),
		EncapsulatedLen: EncapsulatedKeySize,
		CiphertextLen:   uint64(len(plaintext) + AEADOverhead),
	}
	headerBytes, err := header.marshalBinary()
	if err != nil {
		return nil, err
	}
	if err := validatePayloadBinding(plaintext, header); err != nil {
		return nil, err
	}

	sender, err := hpkeSuite.NewSender(recipient, hpkeInfo)
	if err != nil {
		return nil, fail(op, CodeRecipientKey, err)
	}
	encapsulated, sealer, err := sender.Setup(random)
	if err != nil {
		return nil, fail(op, CodeRandomness, err)
	}
	if len(encapsulated) != EncapsulatedKeySize {
		return nil, fail(op, CodeEncapsulatedKey, nil)
	}
	ciphertext, err := sealer.Seal(plaintext, headerBytes)
	if err != nil {
		return nil, fail(op, CodeHPKE, err)
	}
	if len(ciphertext) != len(plaintext)+AEADOverhead {
		return nil, fail(op, CodeCiphertextLength, nil)
	}

	unsigned := make([]byte, 0, HeaderSize+len(encapsulated)+len(ciphertext))
	unsigned = append(unsigned, headerBytes...)
	unsigned = append(unsigned, encapsulated...)
	unsigned = append(unsigned, ciphertext...)
	signature, err := signer.Sign(random, unsigned, crypto.Hash(0))
	if err != nil {
		return nil, fail(op, CodeSigningKey, err)
	}
	if len(signature) != SignatureSize {
		return nil, fail(op, CodeSignature, errors.New("unexpected signature size"))
	}

	result := make([]byte, 0, len(unsigned)+SignatureSize)
	result = append(result, unsigned...)
	result = append(result, signature...)

	return result, nil
}
