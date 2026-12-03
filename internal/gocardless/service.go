package gocardless

import (
	"crypto/rand"
	"database/sql"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

// defaultAuthSessionTTL is how long a started authorization stays claimable. Bank-side
// authentication is slow: the real BGL flow took about five minutes, so ten minutes left a thin
// margin. Enable Banking keeps its own, shorter lifetime.
const defaultAuthSessionTTL = 20 * time.Minute

// Config carries the Service dependencies; zero values select production defaults.
type Config struct {
	Now              func() time.Time
	Random           io.Reader
	AuthSessionTTL   time.Duration
	APIBaseURL       string
	HTTPClient       *http.Client
	MaxResponseBytes int64
	// AllowSandbox lets the catalog and authorization start reach GoCardless's synthetic sandbox
	// bank. It is off by default so a typo or curiosity cannot connect a bank whose fake
	// transactions would reach the phone.
	AllowSandbox bool
	// Lifecycle is the lifecycle shared with the other providers; a nil value creates a private one.
	Lifecycle *banking.Lifecycle
	// CallbackBaseURL is where GoCardless sends the browser back, without a path: Bridge's phone name
	// over https. Empty reads the connector_base_url setting, as ln-connector did.
	CallbackBaseURL string
}

// Service owns GoCardless credential custody and the token graph for one activation.
type Service struct {
	database *sql.DB
	// minter calls the token endpoint, which takes no bearer token; client carries the manager and
	// serves every other endpoint.
	minter    *Client
	client    *Client
	tokens    *TokenManager
	lifecycle *banking.Lifecycle
	now       func() time.Time
	random    io.Reader
	authTTL   time.Duration
	// allowSandbox is Config.AllowSandbox.
	allowSandbox bool
	// pollInterval spaces the account readiness reads during completion.
	pollInterval time.Duration
	// startTimeout and completionTimeout bound the two browser-facing calls; they default to the
	// constants and exist as fields so tests can shorten them.
	startTimeout      time.Duration
	completionTimeout time.Duration
	// background tracks the best-effort deletions that run off the response path.
	background   sync.WaitGroup
	credentials  sync.RWMutex
	callbackBase string
}

// Wait blocks until every best-effort deletion started so far has finished. A reseal calls it
// before closing the database so no cleanup outlives the activation that started it.
func (s *Service) Wait() {
	s.background.Wait()
}

func NewService(database *sql.DB, config Config) *Service {
	if config.Now == nil {
		config.Now = time.Now
	}
	clientConfig := ClientConfig{
		BaseURL:          config.APIBaseURL,
		HTTPClient:       config.HTTPClient,
		MaxResponseBytes: config.MaxResponseBytes,
	}
	if config.Random == nil {
		config.Random = rand.Reader
	}
	if config.AuthSessionTTL <= 0 {
		config.AuthSessionTTL = defaultAuthSessionTTL
	}
	if config.Lifecycle == nil {
		config.Lifecycle = banking.NewLifecycle(database, config.Now)
	}
	service := &Service{database: database, now: config.Now, lifecycle: config.Lifecycle,
		random: config.Random, authTTL: config.AuthSessionTTL, allowSandbox: config.AllowSandbox,
		pollInterval: defaultPollInterval,
		startTimeout: startTimeout, completionTimeout: completionTimeout, callbackBase: config.CallbackBaseURL}
	service.minter = NewClient(nil, clientConfig)
	service.tokens = NewTokenManager(service.minter, service.storedSecrets, config.Now)
	service.client = NewClient(service.tokens, clientConfig)
	config.Lifecycle.Register(providerGoCardless, revoker{client: service.client})

	return service
}
