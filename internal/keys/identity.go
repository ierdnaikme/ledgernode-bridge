package keys

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"io"
)

// Identity is an Ed25519 signing key held in memory: the bank-data key, read from the vault.
type Identity struct {
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
	keyID      [32]byte
}

// Public implements crypto.Signer.
func (i *Identity) Public() crypto.PublicKey {
	return i.PublicKey()
}

// Sign implements crypto.Signer without exposing the private key bytes.
func (i *Identity) Sign(random io.Reader, message []byte, options crypto.SignerOpts) ([]byte, error) {
	return i.privateKey.Sign(random, message, options)
}

// PublicKey returns a defensive copy of the connector Ed25519 public key.
func (i *Identity) PublicKey() ed25519.PublicKey {
	return bytes.Clone(i.publicKey)
}

// KeyID is SHA-256 over the raw 32-byte Ed25519 public key.
func (i *Identity) KeyID() [32]byte {
	return i.keyID
}

func newIdentity(privateKey ed25519.PrivateKey) *Identity {
	privateCopy := ed25519.PrivateKey(bytes.Clone(privateKey))
	publicKey := bytes.Clone(privateCopy.Public().(ed25519.PublicKey))

	return &Identity{
		privateKey: privateCopy,
		publicKey:  publicKey,
		keyID:      sha256.Sum256(publicKey),
	}
}
