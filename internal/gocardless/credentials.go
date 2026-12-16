package gocardless

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	maxSecretIDLength  = 128
	maxSecretKeyLength = 1024
)

var (
	ErrInvalidSecretID  = errors.New("the GoCardless secret ID is malformed")
	ErrInvalidSecretKey = errors.New("the GoCardless secret key is malformed")
)

// CredentialStatus is everything the admin UI may show about the installed secrets. The secret key
// is never rendered, returned, or logged — only its SHA-256 fingerprint.
type CredentialStatus struct {
	Configured  bool
	SecretID    string
	Fingerprint string
	InstalledAt time.Time
}

// ValidateSecretID accepts the dashed-UUID shape GoCardless issues, without pinning its exact form.
func ValidateSecretID(value string) error {
	if value == "" || len(value) > maxSecretIDLength {
		return ErrInvalidSecretID
	}
	for _, c := range value {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
			return ErrInvalidSecretID
		}
	}

	return nil
}

// ValidateSecretKey accepts printable ASCII without whitespace.
func ValidateSecretKey(value string) error {
	if value == "" || len(value) > maxSecretKeyLength {
		return ErrInvalidSecretKey
	}
	for _, c := range value {
		if c <= ' ' || c >= 0x7f {
			return ErrInvalidSecretKey
		}
	}

	return nil
}

func fingerprintOf(key string) []byte {
	sum := sha256.Sum256([]byte(key))

	return sum[:]
}

// readCredentialRow returns ErrNotConfigured when no usable row exists.
func readCredentialRow(ctx context.Context, database *sql.DB) (id, key string, fingerprint []byte, installedAt time.Time, err error) {
	var installed int64
	err = database.QueryRowContext(ctx,
		"SELECT secret_id, secret_key, key_fingerprint, installed_at FROM gocardless_credentials WHERE id = 1",
	).Scan(&id, &key, &fingerprint, &installed)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil, time.Time{}, ErrNotConfigured
	}
	if err != nil {
		return "", "", nil, time.Time{}, fmt.Errorf("read GoCardless credentials: %w", err)
	}
	if len(fingerprint) != 32 {
		return "", "", nil, time.Time{}, ErrNotConfigured
	}

	return id, key, fingerprint, time.Unix(installed, 0).UTC(), nil
}

// storedSecrets is the Secrets reader for the token manager.
func (s *Service) storedSecrets(ctx context.Context) (string, string, error) {
	s.credentials.RLock()
	defer s.credentials.RUnlock()
	id, key, _, _, err := readCredentialRow(ctx, s.database)

	return id, key, err
}

// CredentialStatus reports installation state without exposing the secret key.
func (s *Service) CredentialStatus(ctx context.Context) (CredentialStatus, error) {
	s.credentials.RLock()
	defer s.credentials.RUnlock()
	id, _, fingerprint, installedAt, err := readCredentialRow(ctx, s.database)
	if errors.Is(err, ErrNotConfigured) {
		return CredentialStatus{}, nil
	}
	if err != nil {
		return CredentialStatus{}, err
	}

	return CredentialStatus{
		Configured:  true,
		SecretID:    id,
		Fingerprint: hex.EncodeToString(fingerprint),
		InstalledAt: installedAt,
	}, nil
}

// InstallCredentials authenticates a candidate secret pair against GoCardless before anything is
// written. Any failure leaves the previous row intact.
func (s *Service) InstallCredentials(ctx context.Context, secretID, secretKey string) (CredentialStatus, error) {
	secretID, secretKey = strings.TrimSpace(secretID), strings.TrimSpace(secretKey)
	if err := ValidateSecretID(secretID); err != nil {
		return CredentialStatus{}, err
	}
	if err := ValidateSecretKey(secretKey); err != nil {
		return CredentialStatus{}, err
	}
	if err := ValidateSecrets(ctx, s.minter, secretID, secretKey); err != nil {
		return CredentialStatus{}, err
	}
	installedAt := s.now().UTC()
	s.credentials.Lock()
	_, err := s.database.ExecContext(ctx, `
		INSERT INTO gocardless_credentials(id, secret_id, secret_key, key_fingerprint, installed_at)
		VALUES (1, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			secret_id = excluded.secret_id,
			secret_key = excluded.secret_key,
			key_fingerprint = excluded.key_fingerprint,
			installed_at = excluded.installed_at
	`, secretID, secretKey, fingerprintOf(secretKey), installedAt.Unix())
	s.credentials.Unlock()
	if err != nil {
		return CredentialStatus{}, fmt.Errorf("store GoCardless credentials: %w", err)
	}
	// After the unlock: the token manager takes its own mutex before reading the secrets.
	s.tokens.Reset()

	return s.CredentialStatus(ctx)
}

// VerifyCredentials re-runs the live check for the installed secrets.
func (s *Service) VerifyCredentials(ctx context.Context) (CredentialStatus, error) {
	status, err := s.CredentialStatus(ctx)
	if err != nil {
		return CredentialStatus{}, err
	}
	if !status.Configured {
		return CredentialStatus{}, ErrNotConfigured
	}
	id, key, err := s.storedSecrets(ctx)
	if err != nil {
		return CredentialStatus{}, err
	}
	if err := ValidateSecrets(ctx, s.minter, id, key); err != nil {
		return CredentialStatus{}, err
	}

	return status, nil
}

// DestroyCredentials removes the secrets. Bank connections and their account state remain; they
// fail not_configured until secrets are installed again.
func (s *Service) DestroyCredentials(ctx context.Context) error {
	s.credentials.Lock()
	_, err := s.database.ExecContext(ctx, "DELETE FROM gocardless_credentials WHERE id = 1")
	s.credentials.Unlock()
	if err != nil {
		return fmt.Errorf("delete GoCardless credentials: %w", err)
	}
	s.tokens.Reset()

	return nil
}
