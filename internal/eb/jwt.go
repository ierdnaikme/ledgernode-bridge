package eb

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"
)

const (
	jwtIssuer              = "enablebanking.com"
	jwtAudience            = "api.enablebanking.com"
	jwtLifetime            = time.Hour
	maxApplicationIDLength = 128
)

// Credentials are the caller's own Enable Banking application identity. The private key is loaded
// for one request and never cached beyond it.
type Credentials struct {
	ApplicationID string
	PrivateKey    *rsa.PrivateKey
}

// JSON field order is the sorted-key order the iOS signer emits, so both implementations produce
// byte-identical segments for the shared known-answer vector.
type jwtHeader struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"typ"`
}

type jwtClaims struct {
	Audience  string `json:"aud"`
	ExpiresAt int64  `json:"exp"`
	IssuedAt  int64  `json:"iat"`
	Issuer    string `json:"iss"`
}

// SignJWT builds the short-lived RS256 bearer token for one Enable Banking request.
func SignJWT(credentials Credentials, now time.Time) (string, error) {
	if err := ValidateApplicationID(credentials.ApplicationID); err != nil {
		return "", err
	}
	if credentials.PrivateKey == nil {
		return "", ErrNotConfigured
	}
	issuedAt := now.UTC().Unix()
	header, err := encodeJWTSegment(jwtHeader{
		Algorithm: "RS256",
		KeyID:     credentials.ApplicationID,
		Type:      "JWT",
	})
	if err != nil {
		return "", err
	}
	claims, err := encodeJWTSegment(jwtClaims{
		Audience:  jwtAudience,
		ExpiresAt: issuedAt + int64(jwtLifetime.Seconds()),
		IssuedAt:  issuedAt,
		Issuer:    jwtIssuer,
	})
	if err != nil {
		return "", err
	}
	signingInput := header + "." + claims
	digest := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPKCS1v15(rand.Reader, credentials.PrivateKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign Enable Banking request: %w", err)
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func encodeJWTSegment(value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("encode Enable Banking token segment: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(encoded), nil
}

// ValidateApplicationID keeps the value inside the character set Enable Banking issues, which also
// keeps it free of JSON escaping differences between implementations.
func ValidateApplicationID(value string) error {
	if value == "" || len(value) > maxApplicationIDLength {
		return ErrInvalidApplicationID
	}
	for _, character := range value {
		switch {
		case character >= 'a' && character <= 'z',
			character >= 'A' && character <= 'Z',
			character >= '0' && character <= '9',
			character == '-', character == '_', character == '.':
		default:
			return ErrInvalidApplicationID
		}
	}

	return nil
}
