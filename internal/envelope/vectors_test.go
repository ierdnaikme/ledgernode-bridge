package envelope

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type publishedValidEnvelope struct {
	Format                 string `json:"format"`
	RecipientPrivateKeyHex string `json:"recipient_private_key_hex"`
	RecipientPublicKeyHex  string `json:"recipient_public_key_hex"`
	SigningPrivateSeedHex  string `json:"signing_private_seed_hex"`
	SigningPublicKeyHex    string `json:"signing_public_key_hex"`
	ConnectorID            string `json:"connector_id"`
	ExportID               string `json:"export_id"`
	CreatedAt              uint64 `json:"created_at_unix"`
	ExpiresAt              uint64 `json:"expires_at_unix"`
	HPKERandomnessHex      string `json:"hpke_randomness_hex"`
	PlaintextHex           string `json:"plaintext_hex"`
	EnvelopeHex            string `json:"envelope_hex"`
}

type publishedMalformedSet struct {
	Format string                       `json:"format"`
	Cases  []publishedMalformedEnvelope `json:"cases"`
}

type publishedMalformedEnvelope struct {
	Name                   string `json:"name"`
	ExpectedError          string `json:"expected_error"`
	EnvelopeHex            string `json:"envelope_hex"`
	RecipientPrivateKeyHex string `json:"recipient_private_key_hex"`
	SigningPublicKeyHex    string `json:"signing_public_key_hex"`
	ExpectedConnectorID    string `json:"expected_connector_id"`
}

func TestPublishedValidEnvelope(t *testing.T) {
	t.Parallel()
	vector := loadValidEnvelope(t)
	recipientPublic := decodeHex(t, vector.RecipientPublicKeyHex)
	signingSeed := decodeHex(t, vector.SigningPrivateSeedHex)
	signer := ed25519.NewKeyFromSeed(signingSeed)
	connectorID, err := ParseUUID(vector.ConnectorID)
	if err != nil {
		t.Fatal(err)
	}
	exportID, err := ParseUUID(vector.ExportID)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := Seal(
		bytes.NewReader(decodeHex(t, vector.HPKERandomnessHex)),
		recipientPublic,
		signer,
		Metadata{ConnectorID: connectorID, ExportID: exportID, CreatedAt: vector.CreatedAt, ExpiresAt: vector.ExpiresAt},
		decodeHex(t, vector.PlaintextHex),
	)
	if err != nil {
		t.Fatal(err)
	}
	want := decodeHex(t, vector.EnvelopeHex)
	if !bytes.Equal(encoded, want) {
		t.Fatal("published envelope is not reproducible")
	}
	result, err := Open(want, decodeHex(t, vector.RecipientPrivateKeyHex), decodeHex(t, vector.SigningPublicKeyHex), OpenOptions{
		ExpectedConnectorID: connectorID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(result.Plaintext, decodeHex(t, vector.PlaintextHex)) {
		t.Fatal("published envelope plaintext mismatch")
	}
}

func TestPublishedMalformedEnvelopes(t *testing.T) {
	valid := loadValidEnvelope(t)
	var malformed publishedMalformedSet
	loadJSON(t, "envelope-malformed.json", &malformed)
	if malformed.Format != "lnx-malformed-vector-v1" || len(malformed.Cases) < 50 {
		t.Fatalf("malformed vector set is incomplete: %q, %d cases", malformed.Format, len(malformed.Cases))
	}
	defaultConnectorID, err := ParseUUID(valid.ConnectorID)
	if err != nil {
		t.Fatal(err)
	}
	for _, vector := range malformed.Cases {
		vector := vector
		t.Run(vector.Name, func(t *testing.T) {
			t.Parallel()
			privateKey := valid.RecipientPrivateKeyHex
			if vector.RecipientPrivateKeyHex != "" {
				privateKey = vector.RecipientPrivateKeyHex
			}
			signingKey := valid.SigningPublicKeyHex
			if vector.SigningPublicKeyHex != "" {
				signingKey = vector.SigningPublicKeyHex
			}
			connectorID := defaultConnectorID
			if vector.ExpectedConnectorID != "" {
				parsedConnectorID, parseErr := ParseUUID(vector.ExpectedConnectorID)
				if parseErr != nil {
					t.Fatal(parseErr)
				}
				connectorID = parsedConnectorID
			}
			_, err := Open(
				decodeHex(t, vector.EnvelopeHex),
				decodeHex(t, privateKey),
				ed25519.PublicKey(decodeHex(t, signingKey)),
				OpenOptions{ExpectedConnectorID: connectorID},
			)
			if got := CodeOf(err); got != ErrorCode(vector.ExpectedError) {
				t.Fatalf("Open() code = %q, want %q (err %v)", got, vector.ExpectedError, err)
			}
		})
	}
}

func loadValidEnvelope(t testing.TB) publishedValidEnvelope {
	t.Helper()
	var vector publishedValidEnvelope
	loadJSON(t, "envelope-valid.json", &vector)
	if vector.Format != "lnx-envelope-vector-v1" {
		t.Fatalf("valid vector format = %q", vector.Format)
	}

	return vector
}

func loadJSON(t testing.TB, name string, destination any) {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("..", "..", "spec", "vectors", "inherited", name)) //nolint:gosec // Test callers supply fixed fixture filenames.
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(content, destination); err != nil {
		t.Fatal(err)
	}
}

func decodeHex(t testing.TB, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}

	return decoded
}
