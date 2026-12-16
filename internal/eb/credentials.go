package eb

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/keys"
)

// CredentialStatus is everything the admin UI may show about the installed application key. The
// key itself is never rendered, returned, or logged — only its SHA-256 fingerprint.
type CredentialStatus struct {
	Configured    bool
	ApplicationID string
	Fingerprint   string
	UploadedAt    time.Time
}

// CredentialCheck is the result of a live `GET /application` validation.
type CredentialCheck struct {
	Status             CredentialStatus
	ApplicationName    string
	Environment        string
	CallbackURL        string
	CallbackKnown      bool
	CallbackRegistered bool
}

func readCredentialRow(ctx context.Context, database *sql.DB) (string, keys.Fingerprint, time.Time, error) {
	var applicationID string
	var fingerprint []byte
	var uploadedAt int64
	err := database.QueryRowContext(ctx,
		"SELECT application_id, key_fingerprint, uploaded_at FROM eb_credentials WHERE id = 1",
	).Scan(&applicationID, &fingerprint, &uploadedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", keys.Fingerprint{}, time.Time{}, ErrNotConfigured
	}
	if err != nil {
		return "", keys.Fingerprint{}, time.Time{}, fmt.Errorf("read Enable Banking credentials: %w", err)
	}
	if len(fingerprint) != 32 {
		return "", keys.Fingerprint{}, time.Time{}, ErrNotConfigured
	}
	var value keys.Fingerprint
	copy(value[:], fingerprint)

	return applicationID, value, time.Unix(uploadedAt, 0).UTC(), nil
}

// CredentialStatus reports installation state. A row without its key file (or the reverse) reads
// as not configured, so a half-destroyed credential can never be used.
func (s *Service) CredentialStatus(ctx context.Context) (CredentialStatus, error) {
	s.credentials.RLock()
	defer s.credentials.RUnlock()
	return s.credentialStatus(ctx)
}

func (s *Service) credentialStatus(ctx context.Context) (CredentialStatus, error) {
	applicationID, fingerprint, uploadedAt, err := readCredentialRow(ctx, s.database)
	if errors.Is(err, ErrNotConfigured) {
		return CredentialStatus{}, nil
	}
	if err != nil {
		return CredentialStatus{}, err
	}
	exists, err := s.store.Exists(ctx, fingerprint)
	if err != nil {
		return CredentialStatus{}, fmt.Errorf("inspect Enable Banking key: %w", err)
	}
	if !exists {
		return CredentialStatus{}, nil
	}

	return CredentialStatus{
		Configured:    true,
		ApplicationID: applicationID,
		Fingerprint:   hex.EncodeToString(fingerprint[:]),
		UploadedAt:    uploadedAt,
	}, nil
}

// InstallCredentials authenticates a candidate application ID and PEM against Enable Banking
// before anything is written, then stores the key `0600` and records its fingerprint.
func (s *Service) InstallCredentials(ctx context.Context, applicationID string, keyPEM []byte) (CredentialCheck, error) {
	applicationID = strings.TrimSpace(applicationID)
	if err := ValidateApplicationID(applicationID); err != nil {
		return CredentialCheck{}, err
	}
	privateKey, fingerprint, err := keys.ParseEnableBankingKey(keyPEM)
	if err != nil {
		return CredentialCheck{}, ErrInvalidKey
	}
	application, err := s.client.ApplicationWith(ctx, Credentials{
		ApplicationID: applicationID,
		PrivateKey:    privateKey,
	})
	if err != nil {
		return CredentialCheck{}, err
	}
	if application.Active != nil && !*application.Active {
		return CredentialCheck{}, ErrInvalidCredential
	}
	s.credentials.Lock()
	defer s.credentials.Unlock()
	var previous *keys.Fingerprint
	_, previousFingerprint, _, previousErr := readCredentialRow(ctx, s.database)
	if previousErr == nil {
		previous = &previousFingerprint
	} else if !errors.Is(previousErr, ErrNotConfigured) {
		return CredentialCheck{}, previousErr
	}
	if _, err := s.store.Install(ctx, keyPEM); err != nil {
		return CredentialCheck{}, ErrInvalidKey
	}
	if _, err := s.database.ExecContext(ctx, `
		INSERT INTO eb_credentials(id, application_id, key_fingerprint, uploaded_at)
		VALUES (1, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			application_id = excluded.application_id,
			key_fingerprint = excluded.key_fingerprint,
			uploaded_at = excluded.uploaded_at
	`, applicationID, fingerprint[:], s.now().UTC().Unix()); err != nil {
		if previous == nil || *previous != fingerprint {
			_ = s.store.Destroy(ctx, fingerprint)
		}
		return CredentialCheck{}, fmt.Errorf("store Enable Banking credentials: %w", err)
	}
	if err := s.store.Reconcile(ctx, &fingerprint); err != nil {
		return CredentialCheck{}, fmt.Errorf("remove replaced Enable Banking key: %w", err)
	}
	status, err := s.credentialStatus(ctx)
	if err != nil {
		return CredentialCheck{}, err
	}

	return s.describe(ctx, status, application), nil
}

// describe compares the connector's exact callback URL against the application's registered
// redirect URLs so the wizard can warn before the first authorization fails at the bank.
func (s *Service) describe(ctx context.Context, status CredentialStatus, application Application) CredentialCheck {
	check := CredentialCheck{
		Status:          status,
		ApplicationName: application.Name,
		Environment:     application.Environment,
	}
	callbackURL, err := s.CallbackURL(ctx)
	if err != nil {
		return check
	}
	check.CallbackURL = callbackURL
	if len(application.RedirectURLs) == 0 {
		return check
	}
	check.CallbackKnown = true
	for _, registered := range application.RedirectURLs {
		if strings.TrimSpace(registered) == callbackURL {
			check.CallbackRegistered = true
			break
		}
	}

	return check
}

// VerifyCredentials re-runs the live check for the installed credentials.
func (s *Service) VerifyCredentials(ctx context.Context) (CredentialCheck, error) {
	status, err := s.CredentialStatus(ctx)
	if err != nil {
		return CredentialCheck{}, err
	}
	if !status.Configured {
		return CredentialCheck{}, ErrNotConfigured
	}
	application, err := s.client.Application(ctx)
	if err != nil {
		return CredentialCheck{}, err
	}

	return s.describe(ctx, status, application), nil
}

// DestroyCredentials removes the key file and the credential row. Bank connections and their
// account state remain; they simply stop being usable until new credentials are installed.
func (s *Service) DestroyCredentials(ctx context.Context) error {
	s.credentials.Lock()
	defer s.credentials.Unlock()
	if _, err := s.database.ExecContext(ctx, "DELETE FROM eb_credentials WHERE id = 1"); err != nil {
		return fmt.Errorf("delete Enable Banking credentials: %w", err)
	}
	if err := s.store.DestroyAll(ctx); err != nil && !errors.Is(err, keys.ErrNotFound) {
		return fmt.Errorf("destroy Enable Banking key: %w", err)
	}

	return nil
}
