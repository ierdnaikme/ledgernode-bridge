//go:build libsqlite3

package keys_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/keys"
)

// The active service graph reaches Enable Banking key versions through the protected store. These
// tests prove that store behaves exactly like the filesystem one it replaces, including the
// half-destroyed credential rule an active graph depends on.

func enableBankingPEM(t *testing.T) []byte {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})
}

func TestProtectedEnableBankingKeysRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	database := openProtected(t)
	store := keys.NewProtectedEnableBankingKeys(database, func() time.Time {
		return time.Unix(1_700_000_000, 0).UTC()
	})

	fingerprint, err := store.Install(ctx, enableBankingPEM(t))
	if err != nil {
		t.Fatal(err)
	}
	exists, err := store.Exists(ctx, fingerprint)
	if err != nil || !exists {
		t.Fatalf("exists = %v, %v", exists, err)
	}
	loaded, loadedFingerprint, err := store.Load(ctx, fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if loadedFingerprint != fingerprint || loaded.Validate() != nil {
		t.Fatal("the loaded key does not match its selector")
	}

	// A second version is installed beside the first, and reconciliation keeps only the selected one.
	replacement, err := store.Install(ctx, enableBankingPEM(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Reconcile(ctx, &replacement); err != nil {
		t.Fatal(err)
	}
	if exists, err := store.Exists(ctx, fingerprint); err != nil || exists {
		t.Fatalf("replaced version exists = %v, %v", exists, err)
	}

	if err := store.DestroyAll(ctx); err != nil {
		t.Fatal(err)
	}
	if exists, err := store.Exists(ctx, replacement); err != nil || exists {
		t.Fatalf("destroyed version exists = %v, %v", exists, err)
	}
	if err := store.Destroy(ctx, replacement); !errors.Is(err, keys.ErrNotFound) {
		t.Fatalf("destroying an absent version = %v", err)
	}
}

func TestProtectedEnableBankingKeysToleratesAMissingSelectedVersion(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store := keys.NewProtectedEnableBankingKeys(openProtected(t), nil)

	// A credential row whose key version is gone must read as unconfigured, not fail the whole
	// activation: a half-destroyed credential is unusable, never fatal.
	var absent keys.Fingerprint
	absent[0] = 0x11
	if err := store.Reconcile(ctx, &absent); err != nil {
		t.Fatalf("reconcile with a missing selected version = %v", err)
	}
	if exists, err := store.Exists(ctx, absent); err != nil || exists {
		t.Fatalf("exists = %v, %v", exists, err)
	}
}
