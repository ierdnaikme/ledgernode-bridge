package keys

import (
	"crypto/rsa"
	"encoding/hex"
)

const (
	maxEnableBankingPEM = 64 * 1024
	minimumRSAKeyBits   = 2048
)

// Fingerprint is SHA-256 over the DER SubjectPublicKeyInfo representation.
type Fingerprint [32]byte

func (f Fingerprint) String() string {
	return hex.EncodeToString(f[:])
}

// ParseEnableBankingKey validates an uploaded PEM before anything is stored, so a
// credential wizard can authenticate a candidate key against Enable Banking without replacing a
// working key on failure.
func ParseEnableBankingKey(input []byte) (*rsa.PrivateKey, Fingerprint, error) {
	if len(input) == 0 || len(input) > maxEnableBankingPEM {
		return nil, Fingerprint{}, ErrInvalidKey
	}
	privateKey, err := parseRSAKey(input)
	if err != nil {
		return nil, Fingerprint{}, err
	}
	fingerprint, err := fingerprintRSA(privateKey)
	if err != nil {
		return nil, Fingerprint{}, err
	}

	return privateKey, fingerprint, nil
}
