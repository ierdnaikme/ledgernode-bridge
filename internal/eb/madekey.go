package eb

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/keys"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Bridge makes the application key itself, inside the vault, and shows only its public half to paste
// into Enable Banking's control panel; no private key is ever uploaded. The application id is typed
// afterwards. Until then, the key is named by its fingerprint in a setting, so that a service built
// before the id is known keeps it.

// MadeKeyBits is the size of the RSA key Bridge makes.
const MadeKeyBits = 4096

// madeKeySetting names the fingerprint of the key Bridge made last.
const madeKeySetting = "enable_banking_made_key"

// ErrKeyExists refuses to make a key where one is, unless the owner asked to replace it.
var ErrKeyExists = errors.New("an Enable Banking key exists already")

// ErrNoKey is an application id typed before any key was made.
var ErrNoKey = errors.New("no Enable Banking key has been made")

// keyBits is MadeKeyBits; tests make smaller keys.
var keyBits = MadeKeyBits

// MadeKey is the public side of the key Bridge made.
type MadeKey struct {
	Fingerprint  string // SHA-256 of the public key's DER, in hex
	PublicKeyPEM string // the text to paste into the control panel
	MadeAt       time.Time
}

func madeKeyFingerprint(ctx context.Context, db *sql.DB) (*keys.Fingerprint, error) {
	var value string
	err := db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, madeKeySetting).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the made Enable Banking key: %w", err)
	}
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != len(keys.Fingerprint{}) {
		return nil, nil
	}
	f := keys.Fingerprint(raw)
	return &f, nil
}

// MakeKey makes a new RSA key, stores it in the database and returns its public side. With replace
// false it refuses when a key exists. A replaced key and its application id are removed: the old key
// stops working at Enable Banking.
func (s *Service) MakeKey(ctx context.Context, replace bool) (MadeKey, error) {
	s.credentials.Lock()
	defer s.credentials.Unlock()
	current, err := s.currentKeyFingerprint(ctx)
	if err != nil {
		return MadeKey{}, err
	}
	if current != nil && !replace {
		return MadeKey{}, ErrKeyExists
	}
	key, err := rsa.GenerateKey(rand.Reader, keyBits)
	if err != nil {
		return MadeKey{}, fmt.Errorf("make the Enable Banking key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return MadeKey{}, err
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	wire.Wipe(der)
	fingerprint, err := s.store.Install(ctx, block)
	wire.Wipe(block)
	if err != nil {
		return MadeKey{}, fmt.Errorf("store the Enable Banking key: %w", err)
	}
	now := s.now().UTC()
	tx, err := s.database.BeginTx(ctx, nil)
	if err != nil {
		return MadeKey{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM eb_credentials WHERE id = 1`); err != nil {
		return MadeKey{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		madeKeySetting, fingerprint.String(), now.Unix()); err != nil {
		return MadeKey{}, err
	}
	if err := tx.Commit(); err != nil {
		_ = s.store.Destroy(ctx, fingerprint)
		return MadeKey{}, fmt.Errorf("record the Enable Banking key: %w", err)
	}
	if err := s.store.Reconcile(ctx, &fingerprint); err != nil {
		return MadeKey{}, fmt.Errorf("remove the replaced Enable Banking key: %w", err)
	}
	return s.madeKey(ctx, fingerprint)
}

// currentKeyFingerprint is the key in use: the credential's, or else the one made last.
func (s *Service) currentKeyFingerprint(ctx context.Context) (*keys.Fingerprint, error) {
	_, fingerprint, _, err := readCredentialRow(ctx, s.database)
	if err == nil {
		return &fingerprint, nil
	}
	if !errors.Is(err, ErrNotConfigured) {
		return nil, err
	}
	made, err := madeKeyFingerprint(ctx, s.database)
	if err != nil || made == nil {
		return nil, err
	}
	if ok, err := s.store.Exists(ctx, *made); err != nil || !ok {
		return nil, err
	}
	return made, nil
}

// Key returns the public side of the key in use, or false when none was made.
func (s *Service) Key(ctx context.Context) (MadeKey, bool, error) {
	s.credentials.RLock()
	defer s.credentials.RUnlock()
	current, err := s.currentKeyFingerprint(ctx)
	if err != nil || current == nil {
		return MadeKey{}, false, err
	}
	k, err := s.madeKey(ctx, *current)
	return k, err == nil, err
}

func (s *Service) madeKey(ctx context.Context, fingerprint keys.Fingerprint) (MadeKey, error) {
	private, _, err := s.store.Load(ctx, fingerprint)
	if err != nil {
		return MadeKey{}, err
	}
	der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil {
		return MadeKey{}, err
	}
	var madeAt int64
	if err := s.database.QueryRowContext(ctx, `SELECT created_at FROM enable_banking_keys WHERE fingerprint = ?`,
		fingerprint[:]).Scan(&madeAt); err != nil {
		return MadeKey{}, err
	}
	return MadeKey{
		Fingerprint:  fingerprint.String(),
		PublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		MadeAt:       time.Unix(madeAt, 0).UTC(),
	}, nil
}

// SetApplicationID checks the application id against Enable Banking with the key in use and stores
// it only if Enable Banking accepts it.
func (s *Service) SetApplicationID(ctx context.Context, applicationID string) (CredentialCheck, error) {
	applicationID = strings.TrimSpace(applicationID)
	if err := ValidateApplicationID(applicationID); err != nil {
		return CredentialCheck{}, err
	}
	s.credentials.Lock()
	defer s.credentials.Unlock()
	current, err := s.currentKeyFingerprint(ctx)
	if err != nil {
		return CredentialCheck{}, err
	}
	if current == nil {
		return CredentialCheck{}, ErrNoKey
	}
	private, _, err := s.store.Load(ctx, *current)
	if err != nil {
		return CredentialCheck{}, err
	}
	application, err := s.client.ApplicationWith(ctx, Credentials{ApplicationID: applicationID, PrivateKey: private})
	if err != nil {
		return CredentialCheck{}, err
	}
	if application.Active != nil && !*application.Active {
		return CredentialCheck{}, ErrInvalidCredential
	}
	if _, err := s.database.ExecContext(ctx, `
		INSERT INTO eb_credentials(id, application_id, key_fingerprint, uploaded_at) VALUES (1, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET application_id = excluded.application_id,
			key_fingerprint = excluded.key_fingerprint, uploaded_at = excluded.uploaded_at`,
		applicationID, current[:], s.now().UTC().Unix()); err != nil {
		return CredentialCheck{}, fmt.Errorf("store the Enable Banking application id: %w", err)
	}
	status, err := s.credentialStatus(ctx)
	if err != nil {
		return CredentialCheck{}, err
	}
	return s.describe(ctx, status, application), nil
}
