package keys

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
)

// Copying a key out of the Enable Banking Control Panel collapses its newlines into spaces. The
// key material is intact, so the upload must succeed instead of reporting an invalid key.
func TestParseAcceptsWhitespaceMangledPEM(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, minimumRSAKeyBits)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	proper := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	expected, expectedFingerprint, err := ParseEnableBankingKey(proper)
	if err != nil {
		t.Fatal(err)
	}

	for name, mangled := range map[string][]byte{
		"newlines became spaces": []byte(strings.ReplaceAll(string(proper), "\n", " ")),
		"single line, no breaks": []byte(strings.ReplaceAll(string(proper), "\n", "")),
		"carriage returns":       []byte(strings.ReplaceAll(string(proper), "\n", "\r\n")),
		"tabs and spaces":        []byte(strings.ReplaceAll(string(proper), "\n", " \t ")),
	} {
		parsed, fingerprint, err := ParseEnableBankingKey(mangled)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if fingerprint != expectedFingerprint || parsed.N.Cmp(expected.N) != 0 {
			t.Fatalf("%s produced a different key", name)
		}
	}
}

// Repair must not turn genuinely broken input into a key.
func TestParseStillRejectsBrokenPEM(t *testing.T) {
	for name, input := range map[string]string{
		"not a PEM at all":      "hello world",
		"mismatched labels":     oneLine("PRIVATE KEY", "QUJD", "PUBLIC KEY"),
		"empty body":            oneLine("PRIVATE KEY", "", "PRIVATE KEY"),
		"non-base64 body":       oneLine("PRIVATE KEY", "***not base64***", "PRIVATE KEY"),
		"valid base64, not key": oneLine("PRIVATE KEY", "QUJDREVG", "PRIVATE KEY"),
	} {
		if _, _, err := ParseEnableBankingKey([]byte(input)); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("%s error = %v, want ErrInvalidKey", name, err)
		}
	}
}

// oneLine writes PEM armour on one line, as a pasted key with its line breaks lost looks.
func oneLine(begin, body, end string) string {
	if body == "" {
		return "-----BEGIN " + begin + "----- -----END " + end + "-----"
	}
	return "-----BEGIN " + begin + "----- " + body + " -----END " + end + "-----"
}
