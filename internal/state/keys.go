package state

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Private key material lives here and only here, inside SQLCipher. The bank-data key is the
// private_keys row named bank_data; Enable Banking keys are versions in enable_banking_keys.

// ErrNoSigningKey reports encrypted state without a connector signing identity.
var ErrNoSigningKey = errors.New("state database has no bank-data key")

// ErrNoEnableBankingKey reports a missing Enable Banking key version.
var ErrNoEnableBankingKey = errors.New("state database has no such Enable Banking key")

// InsertSigningKey stores the bank-data key, an Ed25519 key, from its 32-byte seed.
func InsertSigningKey(
	ctx context.Context,
	executor Executor,
	seed []byte,
	now time.Time,
) (ed25519.PublicKey, error) {
	if len(seed) != ed25519.SeedSize || allZeroBytes(seed) {
		return nil, errors.New("connector signing seed must be 32 non-zero bytes")
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("unexpected connector signing key type")
	}
	if _, err := executor.ExecContext(ctx, `
		INSERT INTO private_keys (name, private_key, public_key, created_at)
		VALUES ('bank_data', ?, ?, ?)
	`, seed, []byte(publicKey), now.UTC().Unix()); err != nil {
		return nil, fmt.Errorf("insert the bank-data key: %w", err)
	}

	return publicKey, nil
}

// ReadSigningIdentity returns only the public half of the bank-data key.
func ReadSigningIdentity(ctx context.Context, database *sql.DB) ([32]byte, error) {
	var publicKey []byte
	err := database.QueryRowContext(ctx,
		`SELECT public_key FROM private_keys WHERE name = 'bank_data'`).Scan(&publicKey)
	if errors.Is(err, sql.ErrNoRows) {
		return [32]byte{}, ErrNoSigningKey
	}
	if err != nil {
		return [32]byte{}, fmt.Errorf("read the bank-data public key: %w", err)
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return [32]byte{}, errors.New("the stored bank-data public key is malformed")
	}
	var identity [32]byte
	copy(identity[:], publicKey)

	return identity, nil
}

// ReadSigningKey returns the complete signing key for an active service. The caller must not cache
// or copy it beyond the active window.
func ReadSigningKey(ctx context.Context, database *sql.DB) (ed25519.PrivateKey, error) {
	var seed, publicKey []byte
	err := database.QueryRowContext(ctx,
		`SELECT private_key, public_key FROM private_keys WHERE name = 'bank_data'`).Scan(&seed, &publicKey)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoSigningKey
	}
	if err != nil {
		return nil, fmt.Errorf("read connector signing key: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("stored connector signing seed is malformed")
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	derived, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok || !derived.Equal(ed25519.PublicKey(publicKey)) {
		return nil, errors.New("stored connector signing key does not match its public key")
	}

	return privateKey, nil
}

// InsertEnableBankingKey stores one PKCS#8 Enable Banking key version under its fingerprint. Two
// installs of the same key are idempotent; a fingerprint collision with different bytes is refused.
func InsertEnableBankingKey(
	ctx context.Context,
	executor Executor,
	fingerprint [32]byte,
	pkcs8 []byte,
	now time.Time,
) error {
	if allZeroBytes(fingerprint[:]) || len(pkcs8) == 0 {
		return errors.New("enable banking key version requires a fingerprint and key material")
	}
	if _, err := executor.ExecContext(ctx, `
		INSERT INTO enable_banking_keys (fingerprint, private_key_pkcs8, created_at)
		VALUES (?, ?, ?)
		ON CONFLICT(fingerprint) DO NOTHING
	`, fingerprint[:], pkcs8, now.UTC().Unix()); err != nil {
		return fmt.Errorf("insert Enable Banking key: %w", err)
	}

	return nil
}

// ReadEnableBankingKey returns one key version's PKCS#8 bytes.
func ReadEnableBankingKey(ctx context.Context, database *sql.DB, fingerprint [32]byte) ([]byte, error) {
	var pkcs8 []byte
	err := database.QueryRowContext(ctx,
		`SELECT private_key_pkcs8 FROM enable_banking_keys WHERE fingerprint = ?`, fingerprint[:]).Scan(&pkcs8)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoEnableBankingKey
	}
	if err != nil {
		return nil, fmt.Errorf("read Enable Banking key: %w", err)
	}
	if len(pkcs8) == 0 {
		return nil, errors.New("stored Enable Banking key is empty")
	}

	return pkcs8, nil
}

// ListEnableBankingFingerprints returns every stored key version.
func ListEnableBankingFingerprints(ctx context.Context, database *sql.DB) ([][32]byte, error) {
	rows, err := database.QueryContext(ctx,
		`SELECT fingerprint FROM enable_banking_keys ORDER BY created_at, fingerprint`)
	if err != nil {
		return nil, fmt.Errorf("read Enable Banking keys: %w", err)
	}
	defer func() { _ = rows.Close() }()
	fingerprints := make([][32]byte, 0, 4)
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("scan Enable Banking key: %w", err)
		}
		if len(raw) != 32 {
			return nil, errors.New("stored Enable Banking fingerprint is malformed")
		}
		var fingerprint [32]byte
		copy(fingerprint[:], raw)
		fingerprints = append(fingerprints, fingerprint)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate Enable Banking keys: %w", err)
	}

	return fingerprints, nil
}

// DeleteEnableBankingKey removes one key version.
func DeleteEnableBankingKey(ctx context.Context, executor Executor, fingerprint [32]byte) error {
	result, err := executor.ExecContext(ctx,
		`DELETE FROM enable_banking_keys WHERE fingerprint = ?`, fingerprint[:])
	if err != nil {
		return fmt.Errorf("delete Enable Banking key: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count deleted Enable Banking keys: %w", err)
	}
	if affected == 0 {
		return ErrNoEnableBankingKey
	}

	return nil
}

// Executor is the shared subset of *sql.DB and *sql.Tx these repositories need, so every write can
// join a caller's transaction.
type Executor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func allZeroBytes(value []byte) bool {
	var aggregate byte
	for _, item := range value {
		aggregate |= item
	}
	return aggregate == 0
}
