package keys

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"regexp"
)

func parseRSAKey(input []byte) (*rsa.PrivateKey, error) {
	block, rest := pem.Decode(input)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		repaired, ok := repairPEMLines(input)
		if !ok {
			return nil, ErrInvalidKey
		}
		block, rest = pem.Decode(repaired)
		if block == nil || len(bytes.TrimSpace(rest)) != 0 {
			return nil, ErrInvalidKey
		}
	}

	var privateKey *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		parsed, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, ErrInvalidKey
		}
		privateKey = parsed
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, ErrInvalidKey
		}
		var ok bool
		privateKey, ok = parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, ErrInvalidKey
		}
	default:
		return nil, ErrInvalidKey
	}

	if privateKey.N.BitLen() < minimumRSAKeyBits {
		return nil, ErrInvalidKey
	}
	if err := privateKey.Validate(); err != nil {
		return nil, ErrInvalidKey
	}
	privateKey.Precompute()

	return privateKey, nil
}

// pemBlockPattern matches a PEM block whose line structure was lost. Copying a key out of a
// browser turns its newlines into spaces, which PEM decoding rejects outright — the key material
// is intact, so the wrapping is rebuilt rather than blaming the operator for a broken key. Only
// whitespace is touched; every downstream validation still applies to the decoded bytes.
var pemBlockPattern = regexp.MustCompile(`(?s)-----BEGIN ([A-Z][A-Z ]*)-----(.*?)-----END ([A-Z][A-Z ]*)-----`)

const pemLineLength = 64

func repairPEMLines(input []byte) ([]byte, bool) {
	match := pemBlockPattern.FindSubmatch(input)
	if match == nil || !bytes.Equal(match[1], match[3]) {
		return nil, false
	}
	label := match[1]
	body := make([]byte, 0, len(match[2]))
	for _, character := range match[2] {
		switch {
		case character >= 'A' && character <= 'Z',
			character >= 'a' && character <= 'z',
			character >= '0' && character <= '9',
			character == '+', character == '/', character == '=':
			body = append(body, character)
		case character == ' ' || character == '\t' || character == '\n' || character == '\r':
		default:
			return nil, false
		}
	}
	if len(body) == 0 {
		return nil, false
	}
	var rebuilt bytes.Buffer
	rebuilt.WriteString("-----BEGIN ")
	rebuilt.Write(label)
	rebuilt.WriteString("-----\n")
	for start := 0; start < len(body); start += pemLineLength {
		end := start + pemLineLength
		if end > len(body) {
			end = len(body)
		}
		rebuilt.Write(body[start:end])
		rebuilt.WriteByte('\n')
	}
	rebuilt.WriteString("-----END ")
	rebuilt.Write(label)
	rebuilt.WriteString("-----\n")

	return rebuilt.Bytes(), true
}

func marshalRSAPKCS8(privateKey *rsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("marshal Enable Banking key: %w", err)
	}

	return der, nil
}

func fingerprintRSA(privateKey *rsa.PrivateKey) (Fingerprint, error) {
	der, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return Fingerprint{}, fmt.Errorf("marshal Enable Banking public key: %w", err)
	}

	return sha256.Sum256(der), nil
}
