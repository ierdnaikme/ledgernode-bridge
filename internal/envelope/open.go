package envelope

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/cloudflare/circl/hpke"
)

// OpenOptions supplies the locally trusted connector identity and advisory current time.
type OpenOptions struct {
	ExpectedConnectorID [16]byte
	Now                 time.Time
}

// Result contains authenticated envelope metadata and plaintext.
type Result struct {
	Header    Header
	Plaintext []byte
	Expired   bool
}

// Open validates the complete envelope, verifies the pinned signer, and then decrypts it.
func Open(
	input []byte,
	recipientPrivateKey []byte,
	signingPublicKey ed25519.PublicKey,
	options OpenOptions,
) (Result, error) {
	const op = "open"
	header, err := ParseHeader(input)
	if err != nil {
		return Result{}, err
	}
	if err := validateTotalLength(len(input), header); err != nil {
		return Result{}, err
	}
	if allZero(options.ExpectedConnectorID[:]) || header.ConnectorID != options.ExpectedConnectorID {
		return Result{}, fail(op, CodeConnectorID, nil)
	}
	if len(signingPublicKey) != ed25519.PublicKeySize {
		return Result{}, fail(op, CodeSigningKey, nil)
	}
	if sha256.Sum256(signingPublicKey) != header.SigningKeyID {
		return Result{}, fail(op, CodeSigningKeyID, nil)
	}

	scheme := hpke.KEM_P256_HKDF_SHA256.Scheme()
	if len(recipientPrivateKey) != scheme.PrivateKeySize() {
		return Result{}, fail(op, CodeRecipientKey, nil)
	}
	privateKey, err := scheme.UnmarshalBinaryPrivateKey(recipientPrivateKey)
	if err != nil {
		return Result{}, fail(op, CodeRecipientKey, err)
	}
	publicBytes, err := privateKey.Public().MarshalBinary()
	if err != nil {
		return Result{}, fail(op, CodeRecipientKey, err)
	}
	if sha256.Sum256(publicBytes) != header.RecipientKeyID {
		return Result{}, fail(op, CodeRecipientKeyID, nil)
	}

	signatureOffset := len(input) - SignatureSize
	if signatureOffset < HeaderSize+EncapsulatedKeySize {
		return Result{}, fail(op, CodeTotalLength, nil)
	}
	if !ed25519.Verify(signingPublicKey, input[:signatureOffset], input[signatureOffset:]) {
		return Result{}, fail(op, CodeSignature, nil)
	}

	encapsulatedEnd := HeaderSize + int(header.EncapsulatedLen)
	encapsulated := input[HeaderSize:encapsulatedEnd]
	ciphertext := input[encapsulatedEnd:signatureOffset]
	receiver, err := hpkeSuite.NewReceiver(privateKey, hpkeInfo)
	if err != nil {
		return Result{}, fail(op, CodeRecipientKey, err)
	}
	opener, err := receiver.Setup(encapsulated)
	if err != nil {
		return Result{}, fail(op, CodeHPKE, err)
	}
	plaintext, err := opener.Open(ciphertext, input[:HeaderSize])
	if err != nil {
		return Result{}, fail(op, CodeHPKE, err)
	}
	if uint64(len(plaintext)) != header.PayloadSize {
		return Result{}, fail(op, CodePayloadLength, errors.New("decrypted size mismatch"))
	}
	if err := validatePayloadBinding(plaintext, header); err != nil {
		return Result{}, err
	}

	expired := false
	if !options.Now.IsZero() {
		nowUnix := options.Now.Unix()
		if nowUnix > 0 {
			nowSeconds := uint64(nowUnix) //nolint:gosec // A positive int64 always fits in uint64.
			expired = nowSeconds > header.ExpiresAt
		}
	}

	return Result{
		Header:    header,
		Plaintext: plaintext,
		Expired:   expired,
	}, nil
}
