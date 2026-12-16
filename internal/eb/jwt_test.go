package eb

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type publishedJWTVector struct {
	Format        string `json:"format"`
	Description   string `json:"description"`
	PrivateKeyDER string `json:"private_key_pkcs8"`
	ApplicationID string `json:"application_id"`
	IssuedAt      int64  `json:"issued_at"`
	Header        string `json:"header_json"`
	Claims        string `json:"claims_json"`
	Token         string `json:"token"`
}

func TestSignJWTProducesVerifiableToken(t *testing.T) {
	t.Parallel()
	privateKey := testKey(t)
	token, err := SignJWT(
		Credentials{ApplicationID: testApplicationID, PrivateKey: privateKey},
		time.Unix(1_700_000_000, 0),
	)
	if err != nil {
		t.Fatal(err)
	}
	segments := strings.Split(token, ".")
	if len(segments) != 3 {
		t.Fatalf("token segments = %d", len(segments))
	}
	var header map[string]any
	decodeSegment(t, segments[0], &header)
	if header["alg"] != "RS256" || header["typ"] != "JWT" || header["kid"] != testApplicationID {
		t.Fatalf("header = %v", header)
	}
	var claims map[string]any
	decodeSegment(t, segments[1], &claims)
	if claims["iss"] != jwtIssuer || claims["aud"] != jwtAudience {
		t.Fatalf("claims = %v", claims)
	}
	if claims["iat"] != float64(1_700_000_000) || claims["exp"] != float64(1_700_003_600) {
		t.Fatalf("claim lifetime = %v", claims)
	}
	signature, err := base64.RawURLEncoding.DecodeString(segments[2])
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(segments[0] + "." + segments[1]))
	if err := rsa.VerifyPKCS1v15(&privateKey.PublicKey, crypto.SHA256, digest[:], signature); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
}

func TestSignJWTRejectsUnusableCredentials(t *testing.T) {
	t.Parallel()
	privateKey := testKey(t)
	for name, credentials := range map[string]Credentials{
		"empty application ID":   {ApplicationID: "", PrivateKey: privateKey},
		"application ID spaces":  {ApplicationID: "app 1234", PrivateKey: privateKey},
		"application ID quotes":  {ApplicationID: `app"1234`, PrivateKey: privateKey},
		"application ID markup":  {ApplicationID: "app<1234>", PrivateKey: privateKey},
		"application ID too big": {ApplicationID: strings.Repeat("a", 129), PrivateKey: privateKey},
	} {
		if _, err := SignJWT(credentials, testNow); !errors.Is(err, ErrInvalidApplicationID) {
			t.Fatalf("%s error = %v, want ErrInvalidApplicationID", name, err)
		}
	}
	if _, err := SignJWT(Credentials{ApplicationID: testApplicationID}, testNow); !errors.Is(err, ErrNotConfigured) {
		t.Fatal("missing key must not sign")
	}
}

// The vector is a known answer: RS256 over PKCS#1 v1.5 is deterministic, so the same key and clock
// must give these exact bytes.
func TestPublishedJWTVector(t *testing.T) {
	t.Parallel()
	content, err := os.ReadFile(filepath.Join("testdata", "eb-jwt.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector publishedJWTVector
	if err := json.Unmarshal(content, &vector); err != nil {
		t.Fatal(err)
	}
	if vector.PrivateKeyDER != testApplicationKeyDER {
		t.Fatal("the vector key differs from the suite key")
	}
	token, err := SignJWT(
		Credentials{ApplicationID: vector.ApplicationID, PrivateKey: testKey(t)},
		time.Unix(vector.IssuedAt, 0),
	)
	if err != nil {
		t.Fatal(err)
	}
	if token != vector.Token {
		t.Fatalf("token = %s, want %s", token, vector.Token)
	}
	segments := strings.Split(token, ".")
	if decodeSegmentText(t, segments[0]) != vector.Header {
		t.Fatalf("header JSON = %s, want %s", decodeSegmentText(t, segments[0]), vector.Header)
	}
	if decodeSegmentText(t, segments[1]) != vector.Claims {
		t.Fatalf("claims JSON = %s, want %s", decodeSegmentText(t, segments[1]), vector.Claims)
	}
}

func decodeSegment(t testing.TB, segment string, destination any) {
	t.Helper()
	decoded, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(decoded, destination); err != nil {
		t.Fatal(err)
	}
}

func decodeSegmentText(t testing.TB, segment string) string {
	t.Helper()
	decoded, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		t.Fatal(err)
	}

	return string(decoded)
}
