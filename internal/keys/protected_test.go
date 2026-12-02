//go:build libsqlite3

package keys_test

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/keys"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state/statetest"
)

// Private key material belongs inside SQLCipher. These tests prove the encrypted records keep the
// fingerprint selectors and validation.

func openProtected(t *testing.T) *sql.DB {
	t.Helper()
	database, err := statetest.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })

	return database
}

func TestProtectedIdentityRoundTrips(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	database := openProtected(t)
	now := time.Unix(1_700_000_000, 0).UTC()

	created, err := keys.CreateProtectedIdentity(ctx, database, rand.Reader, now)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := keys.LoadProtectedIdentity(ctx, database)
	if err != nil {
		t.Fatal(err)
	}
	if string(loaded.PublicKey()) != string(created.PublicKey()) || loaded.KeyID() != created.KeyID() {
		t.Fatal("the loaded identity differs from the created one")
	}

	// The identity must actually sign, since the archive signature depends on it.
	message := []byte("ln-connector protected identity")
	signature, err := loaded.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(loaded.PublicKey(), message, signature) {
		t.Fatal("the protected identity produced an invalid signature")
	}

	// Only the public half is projected outward.
	identity, err := state.ReadSigningIdentity(ctx, database)
	if err != nil {
		t.Fatal(err)
	}
	if string(identity[:]) != string(created.PublicKey()) {
		t.Fatal("the projected identity differs from the stored public key")
	}
}

func TestProtectedIdentityIsSingular(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	database := openProtected(t)
	now := time.Unix(1_700_000_000, 0).UTC()

	if _, err := keys.CreateProtectedIdentity(ctx, database, rand.Reader, now); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.CreateProtectedIdentity(ctx, database, rand.Reader, now); err == nil {
		t.Fatal("a second connector identity was stored")
	}
}

func TestProtectedIdentityMissingIsNotFound(t *testing.T) {
	t.Parallel()
	if _, err := keys.LoadProtectedIdentity(t.Context(), openProtected(t)); !errors.Is(err, keys.ErrNotFound) {
		t.Fatalf("an empty database returned %v", err)
	}
}

func TestProtectedEnableBankingKeyRoundTrips(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	database := openProtected(t)
	now := time.Unix(1_700_000_000, 0).UTC()
	keyPEM := generateRSAPEM(t)

	fingerprint, err := keys.InstallProtectedEnableBankingKey(ctx, database, keyPEM, now)
	if err != nil {
		t.Fatal(err)
	}
	loaded, got, err := keys.LoadProtectedEnableBankingKey(ctx, database, fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if got != fingerprint {
		t.Fatal("the loaded fingerprint differs from the installed one")
	}
	if err := loaded.Validate(); err != nil {
		t.Fatal(err)
	}

	// Installing the same key twice is idempotent, so a repeated wizard step cannot fail.
	again, err := keys.InstallProtectedEnableBankingKey(ctx, database, keyPEM, now)
	if err != nil || again != fingerprint {
		t.Fatalf("reinstall returned %v, %v", again, err)
	}

	// An unselected version is removed by reconciliation, and the selected one keeps validating.
	other := generateRSAPEM(t)
	otherFingerprint, err := keys.InstallProtectedEnableBankingKey(ctx, database, other, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.ReconcileProtectedEnableBankingKeys(ctx, database, database, &fingerprint); err != nil {
		t.Fatal(err)
	}
	if _, _, err := keys.LoadProtectedEnableBankingKey(ctx, database, otherFingerprint); !errors.Is(err, keys.ErrNotFound) {
		t.Fatalf("an unreferenced key version survived: %v", err)
	}
	if _, _, err := keys.LoadProtectedEnableBankingKey(ctx, database, fingerprint); err != nil {
		t.Fatalf("the selected key version was removed: %v", err)
	}

	// Destroying every credential leaves nothing readable behind.
	if err := keys.ReconcileProtectedEnableBankingKeys(ctx, database, database, nil); err != nil {
		t.Fatal(err)
	}
	remaining, err := state.ListEnableBankingFingerprints(ctx, database)
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 0 {
		t.Fatalf("%d key versions survived a full destroy", len(remaining))
	}
}

// TestProtectedEnableBankingKeyRejectsSubstitution proves the fingerprint selector is recomputed,
// so a swapped record cannot impersonate the selected key.
func TestProtectedEnableBankingKeyRejectsSubstitution(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	database := openProtected(t)
	now := time.Unix(1_700_000_000, 0).UTC()

	fingerprint, err := keys.InstallProtectedEnableBankingKey(ctx, database, generateRSAPEM(t), now)
	if err != nil {
		t.Fatal(err)
	}
	substitute, err := x509.MarshalPKCS8PrivateKey(mustRSAKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx,
		`UPDATE enable_banking_keys SET private_key_pkcs8 = ? WHERE fingerprint = ?`,
		substitute, fingerprint[:]); err != nil {
		t.Fatal(err)
	}
	if _, _, err := keys.LoadProtectedEnableBankingKey(ctx, database, fingerprint); !errors.Is(err, keys.ErrInvalidKey) {
		t.Fatalf("a substituted key loaded: %v", err)
	}
}

func generateRSAPEM(t *testing.T) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(mustRSAKey(t))
	if err != nil {
		t.Fatal(err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func mustRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	return privateKey
}
