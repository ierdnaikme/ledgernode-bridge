package keys

import (
	"context"
	"crypto/rsa"
	"database/sql"
	"errors"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
)

// Two custody media exist for the Enable Banking application key. Protected storage is the one the
// active service graph uses: key versions live inside SQLCipher. The filesystem store remains only
// for an installation that has not been migrated yet and for the migration that imports it.
//
// Both are addressed by the same fingerprint selector and validate the same way, so switching media
// changes where a key rests, never which key is authoritative.

// ProtectedEnableBankingKeys is the SQLCipher-backed Enable Banking key store.
type ProtectedEnableBankingKeys struct {
	database *sql.DB
	now      func() time.Time
}

// NewProtectedEnableBankingKeys returns the encrypted-state key store for one open database.
func NewProtectedEnableBankingKeys(database *sql.DB, now func() time.Time) *ProtectedEnableBankingKeys {
	if now == nil {
		now = time.Now
	}

	return &ProtectedEnableBankingKeys{database: database, now: now}
}

// Install stores one validated, normalized key version.
func (s *ProtectedEnableBankingKeys) Install(ctx context.Context, input []byte) (Fingerprint, error) {
	return InstallProtectedEnableBankingKey(ctx, s.database, input, s.now().UTC())
}

// Load returns the validated RSA private key for short-lived request signing.
func (s *ProtectedEnableBankingKeys) Load(
	ctx context.Context,
	expected Fingerprint,
) (*rsa.PrivateKey, Fingerprint, error) {
	return LoadProtectedEnableBankingKey(ctx, s.database, expected)
}

// Exists reports whether the selected key version is present and still matches its fingerprint.
func (s *ProtectedEnableBankingKeys) Exists(ctx context.Context, expected Fingerprint) (bool, error) {
	_, _, err := LoadProtectedEnableBankingKey(ctx, s.database, expected)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	return true, nil
}

// Destroy removes one key version.
func (s *ProtectedEnableBankingKeys) Destroy(ctx context.Context, fingerprint Fingerprint) error {
	if err := state.DeleteEnableBankingKey(ctx, s.database, fingerprint); err != nil {
		if errors.Is(err, state.ErrNoEnableBankingKey) {
			return ErrNotFound
		}

		return err
	}

	return nil
}

// DestroyAll removes every key version.
func (s *ProtectedEnableBankingKeys) DestroyAll(ctx context.Context) error {
	return s.Reconcile(ctx, nil)
}

// Reconcile removes every key version the database does not select.
//
// A selected version that is absent leaves the credential unconfigured rather than failing: a
// half-destroyed credential must be unusable, not fatal. A present but corrupt version still fails.
func (s *ProtectedEnableBankingKeys) Reconcile(ctx context.Context, expected *Fingerprint) error {
	err := ReconcileProtectedEnableBankingKeys(ctx, s.database, s.database, expected)
	if errors.Is(err, ErrNotFound) {
		return nil
	}

	return err
}
