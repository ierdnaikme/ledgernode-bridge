package eb

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
	"github.com/ierdnaikme/ledgernode-bridge/internal/keys"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
)

const (
	callbackPath           = "/eb/callback"
	defaultAuthSessionTTL  = 10 * time.Minute
	defaultConsentValidity = 90 * 24 * time.Hour
	psuTypePersonal        = "personal"
	psuTypeBusiness        = "business"
	stateBytes             = 32
	maxAuthorizationCode   = 1024
)

type Config struct {
	Now              func() time.Time
	Random           io.Reader
	APIBaseURL       string
	HTTPClient       *http.Client
	AuthSessionTTL   time.Duration
	ConsentFallback  time.Duration
	MaxResponseBytes int64
	// KeyStore is where the application key rests: the store in the encrypted state database.
	// It is required.
	KeyStore KeyStore
	// Lifecycle is the lifecycle shared with the other providers; a nil value creates a private one.
	Lifecycle *banking.Lifecycle
	// CallbackBaseURL is where Enable Banking sends the browser back, without a path: Bridge's phone
	// name over https. Empty reads the connector_base_url setting, as ln-connector did.
	CallbackBaseURL string
	// KeyBits is the size of the RSA key MakeKey makes; zero is MadeKeyBits. Only tests set it, to
	// spend less time; it is never below 2048.
	KeyBits int
}

// KeyStore is where the Enable Banking application key rests, selected by fingerprint.
type KeyStore interface {
	Install(ctx context.Context, input []byte) (keys.Fingerprint, error)
	Load(ctx context.Context, expected keys.Fingerprint) (*rsa.PrivateKey, keys.Fingerprint, error)
	Exists(ctx context.Context, expected keys.Fingerprint) (bool, error)
	Destroy(ctx context.Context, fingerprint keys.Fingerprint) error
	DestroyAll(ctx context.Context) error
	Reconcile(ctx context.Context, expected *keys.Fingerprint) error
}

// Service owns Enable Banking credential custody and the admin-only authorization lifecycle.
type Service struct {
	database        *sql.DB
	store           KeyStore
	client          *Client
	now             func() time.Time
	random          io.Reader
	authTTL         time.Duration
	consentFallback time.Duration
	credentials     sync.RWMutex
	lifecycle       *banking.Lifecycle
	callbackBase    string
	keyBits         int
}

type lockedReader struct {
	mutex  sync.Mutex
	reader io.Reader
}

func (r *lockedReader) Read(destination []byte) (int, error) {
	r.mutex.Lock()
	defer r.mutex.Unlock()

	return r.reader.Read(destination)
}

func NewService(database *sql.DB, dataDirectory string, config Config) (*Service, error) {
	store := config.KeyStore
	if store == nil {
		return nil, errors.New("enable banking: no key store")
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.Random == nil {
		config.Random = rand.Reader
	}
	if config.AuthSessionTTL <= 0 {
		config.AuthSessionTTL = defaultAuthSessionTTL
	}
	if config.ConsentFallback <= 0 {
		config.ConsentFallback = defaultConsentValidity
	}
	if config.Lifecycle == nil {
		config.Lifecycle = banking.NewLifecycle(database, config.Now)
	}
	service := &Service{
		database:        database,
		store:           store,
		now:             config.Now,
		random:          &lockedReader{reader: config.Random},
		authTTL:         config.AuthSessionTTL,
		consentFallback: config.ConsentFallback,
		lifecycle:       config.Lifecycle,
		callbackBase:    config.CallbackBaseURL,
		keyBits:         max(config.KeyBits, 2048),
	}
	if config.KeyBits == 0 {
		service.keyBits = MadeKeyBits
	}
	var expected *keys.Fingerprint
	ctx := context.Background()
	_, fingerprint, _, credentialErr := readCredentialRow(ctx, database)
	if credentialErr == nil {
		expected = &fingerprint
	} else if !errors.Is(credentialErr, ErrNotConfigured) {
		return nil, credentialErr
	} else {
		// A key Bridge made, waiting for its application id, is the one to keep.
		made, err := madeKeyFingerprint(ctx, database)
		if err != nil {
			return nil, err
		}
		expected = made
	}
	if err := store.Reconcile(ctx, expected); err != nil {
		return nil, fmt.Errorf("reconcile Enable Banking credentials: %w", err)
	}
	service.client = NewClient(storedCredentials{
		database: database, store: store, mutex: &service.credentials,
	}, ClientConfig{
		BaseURL:          config.APIBaseURL,
		HTTPClient:       config.HTTPClient,
		Now:              config.Now,
		MaxResponseBytes: config.MaxResponseBytes,
	})
	config.Lifecycle.Register(providerEnableBanking, revoker{client: service.client})

	return service, nil
}

// storedCredentials loads the application ID and RSA key for one request and verifies that the
// stored key is still the key whose fingerprint the administrator installed.
type storedCredentials struct {
	database *sql.DB
	store    KeyStore
	mutex    *sync.RWMutex
}

func (c storedCredentials) Credentials(ctx context.Context) (Credentials, error) {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	applicationID, fingerprint, _, err := readCredentialRow(ctx, c.database)
	if err != nil {
		return Credentials{}, err
	}
	privateKey, keyFingerprint, err := c.store.Load(ctx, fingerprint)
	if err != nil {
		return Credentials{}, ErrNotConfigured
	}
	if keyFingerprint != fingerprint {
		return Credentials{}, ErrNotConfigured
	}

	return Credentials{ApplicationID: applicationID, PrivateKey: privateKey}, nil
}

// CallbackURL is the exact redirect URL registered in the Enable Banking Control Panel.
func (s *Service) CallbackURL(ctx context.Context) (string, error) {
	if s.callbackBase != "" {
		return s.callbackBase + callbackPath, nil
	}
	baseURL, err := state.GetSetting(ctx, s.database, state.ConnectorBaseURLKey)
	if err != nil {
		return "", fmt.Errorf("read connector base URL: %w", err)
	}
	if baseURL == "" {
		return "", ErrBaseURLRequired
	}

	return baseURL + callbackPath, nil
}

func (s *Service) randomBytes(size int) ([]byte, error) {
	value := make([]byte, size)
	if _, err := io.ReadFull(s.random, value); err != nil {
		return nil, fmt.Errorf("generate Enable Banking randomness: %w", err)
	}

	return value, nil
}

func (s *Service) randomUUID() ([16]byte, error) {
	raw, err := s.randomBytes(16)
	if err != nil {
		return [16]byte{}, err
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	var value [16]byte
	copy(value[:], raw)

	return value, nil
}

func encodeToken(value []byte) string {
	return base64.RawURLEncoding.EncodeToString(value)
}

func decodeToken(value string, size int) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != size ||
		base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, ErrInvalidAuthorization
	}

	return decoded, nil
}

func tokenDigest(value []byte) [32]byte {
	return sha256.Sum256(value)
}

func formatUUID(value [16]byte) string {
	return envelope.FormatUUID(value)
}

func parseUUID(value string) ([16]byte, error) {
	parsed, err := envelope.ParseUUID(value)
	if err != nil {
		return [16]byte{}, ErrConnectionNotFound
	}

	return parsed, nil
}
