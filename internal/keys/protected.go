package keys

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
)

// Private key material lives inside the encrypted state database, selected by fingerprint.

// CreateProtectedIdentity generates the connector signing identity directly into encrypted state.
func CreateProtectedIdentity(
	ctx context.Context,
	executor state.Executor,
	random io.Reader,
	now time.Time,
) (*Identity, error) {
	if random == nil {
		random = rand.Reader
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(random, seed); err != nil {
		return nil, fmt.Errorf("generate connector identity: %w", err)
	}
	defer wipeBytes(seed)
	if _, err := state.InsertSigningKey(ctx, executor, seed, now); err != nil {
		return nil, err
	}

	return newIdentity(ed25519.NewKeyFromSeed(seed)), nil
}

// ImportProtectedIdentity stores an existing signing key, which is how a migration preserves the
// connector identity iOS has already pinned.
func ImportProtectedIdentity(
	ctx context.Context,
	executor state.Executor,
	privateKey ed25519.PrivateKey,
	now time.Time,
) (*Identity, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidKey
	}
	seed := privateKey.Seed()
	defer wipeBytes(seed)
	if _, err := state.InsertSigningKey(ctx, executor, seed, now); err != nil {
		return nil, err
	}

	return newIdentity(privateKey), nil
}

// LoadProtectedIdentity returns the connector signing identity from encrypted state.
func LoadProtectedIdentity(ctx context.Context, database *sql.DB) (*Identity, error) {
	privateKey, err := state.ReadSigningKey(ctx, database)
	if errors.Is(err, state.ErrNoSigningKey) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	return newIdentity(privateKey), nil
}

// InstallProtectedEnableBankingKey validates an uploaded PEM and stores one immutable, normalized
// key version addressed by its existing fingerprint.
func InstallProtectedEnableBankingKey(
	ctx context.Context,
	executor state.Executor,
	input []byte,
	now time.Time,
) (Fingerprint, error) {
	privateKey, fingerprint, err := ParseEnableBankingKey(input)
	if err != nil {
		return Fingerprint{}, err
	}
	der, err := marshalRSAPKCS8(privateKey)
	if err != nil {
		return Fingerprint{}, err
	}
	if err := state.InsertEnableBankingKey(ctx, executor, fingerprint, der, now); err != nil {
		return Fingerprint{}, err
	}

	return fingerprint, nil
}

// LoadProtectedEnableBankingKey returns one validated key version for short-lived request signing.
// It recomputes the fingerprint, so a substituted record cannot impersonate the selected key.
func LoadProtectedEnableBankingKey(
	ctx context.Context,
	database *sql.DB,
	expected Fingerprint,
) (*rsa.PrivateKey, Fingerprint, error) {
	der, err := state.ReadEnableBankingKey(ctx, database, expected)
	if errors.Is(err, state.ErrNoEnableBankingKey) {
		return nil, Fingerprint{}, ErrNotFound
	}
	if err != nil {
		return nil, Fingerprint{}, err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, Fingerprint{}, ErrInvalidKey
	}
	privateKey, ok := parsed.(*rsa.PrivateKey)
	if !ok || privateKey.N.BitLen() < minimumRSAKeyBits {
		return nil, Fingerprint{}, ErrInvalidKey
	}
	if err := privateKey.Validate(); err != nil {
		return nil, Fingerprint{}, ErrInvalidKey
	}
	privateKey.Precompute()
	fingerprint, err := fingerprintRSA(privateKey)
	if err != nil {
		return nil, Fingerprint{}, err
	}
	if fingerprint != expected {
		return nil, Fingerprint{}, ErrInvalidKey
	}

	return privateKey, fingerprint, nil
}

// ReconcileProtectedEnableBankingKeys removes every key version the database does not select, so a
// destroyed credential leaves no readable key behind.
func ReconcileProtectedEnableBankingKeys(
	ctx context.Context,
	database *sql.DB,
	executor state.Executor,
	expected *Fingerprint,
) error {
	stored, err := state.ListEnableBankingFingerprints(ctx, database)
	if err != nil {
		return err
	}
	for _, fingerprint := range stored {
		if expected != nil && fingerprint == *expected {
			continue
		}
		if err := state.DeleteEnableBankingKey(ctx, executor, fingerprint); err != nil &&
			!errors.Is(err, state.ErrNoEnableBankingKey) {
			return err
		}
	}
	if expected == nil {
		return nil
	}
	if _, _, err := LoadProtectedEnableBankingKey(ctx, database, *expected); err != nil {
		return err
	}

	return nil
}

func wipeBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
