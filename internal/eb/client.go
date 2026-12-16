package eb

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

const (
	// DefaultBaseURL is the production Enable Banking API origin.
	DefaultBaseURL = "https://api.enablebanking.com"
	// DefaultMaxResponseBytes is the hard per-response cap; over-cap is an error, not a truncation.
	DefaultMaxResponseBytes = 8 << 20
	defaultRequestTimeout   = 30 * time.Second
	userAgent               = "lnbridge"
)

var errRedirectOrigin = errors.New("redirect left the configured Enable Banking origin")

// CredentialSource loads the stored application credentials for exactly one request.
type CredentialSource interface {
	Credentials(context.Context) (Credentials, error)
}

type ClientConfig struct {
	BaseURL          string
	HTTPClient       *http.Client
	Now              func() time.Time
	MaxResponseBytes int64
}

// Client is the bounded Enable Banking API client. Every v1 call is unattended background traffic,
// so no PSU IP, PSU user-agent, or other PSU header is ever attached.
type Client struct {
	baseURL          string
	origin           string
	httpClient       *http.Client
	source           CredentialSource
	now              func() time.Time
	maxResponseBytes int64
}

func NewClient(source CredentialSource, config ClientConfig) *Client {
	if config.BaseURL == "" {
		config.BaseURL = DefaultBaseURL
	}
	if config.HTTPClient == nil {
		config.HTTPClient = &http.Client{Timeout: defaultRequestTimeout}
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.MaxResponseBytes <= 0 {
		config.MaxResponseBytes = DefaultMaxResponseBytes
	}

	baseURL := strings.TrimSuffix(config.BaseURL, "/")
	origin, err := originOf(baseURL)
	if err != nil {
		// An unusable override falls back to the published API rather than sending requests
		// somewhere unintended.
		baseURL = DefaultBaseURL
		origin, _ = originOf(baseURL)
	}
	// Clone a caller-supplied client before installing the security policy. Redirects are a new
	// request and must pass the same exact-origin boundary as the initial one; Go's default policy
	// permits cross-origin redirects and may retain credentials for subdomains.
	httpClient := *config.HTTPClient
	configuredRedirectPolicy := httpClient.CheckRedirect
	httpClient.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		redirectOrigin, originErr := originOf(request.URL.String())
		if originErr != nil || redirectOrigin != origin {
			return errRedirectOrigin
		}
		if configuredRedirectPolicy != nil {
			if err := configuredRedirectPolicy(request, via); err != nil {
				return err
			}
			// A caller policy can mutate the request before returning. Re-check afterwards so a
			// supplied client cannot accidentally undo the exact-origin boundary.
			redirectOrigin, originErr = originOf(request.URL.String())
			if originErr != nil || redirectOrigin != origin {
				return errRedirectOrigin
			}

			return nil
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}

		return nil
	}

	return &Client{
		baseURL:          baseURL,
		origin:           origin,
		httpClient:       &httpClient,
		source:           source,
		now:              config.Now,
		maxResponseBytes: config.MaxResponseBytes,
	}
}

// originOf reduces a base URL to the exact scheme and host every request must stay within.
func originOf(value string) (string, error) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return "", ErrMalformedResponse
	}

	return parsed.Scheme + "://" + parsed.Host, nil
}

// Application validates the stored credentials against Enable Banking.
func (c *Client) Application(ctx context.Context) (Application, error) {
	credentials, err := c.source.Credentials(ctx)
	if err != nil {
		return Application{}, err
	}

	return c.ApplicationWith(ctx, credentials)
}

// ApplicationWith authenticates candidate credentials that are not stored yet, so the wizard never
// replaces a working key with one Enable Banking rejects.
func (c *Client) ApplicationWith(ctx context.Context, credentials Credentials) (Application, error) {
	var application Application
	if err := c.call(ctx, credentials, http.MethodGet, "/application", nil, nil, &application); err != nil {
		return Application{}, err
	}
	if err := application.validate(); err != nil {
		return Application{}, err
	}

	return application, nil
}

// Banks returns the ASPSP catalog, optionally filtered to one ISO 3166-1 alpha-2 country.
func (c *Client) Banks(ctx context.Context, country string) ([]Bank, error) {
	credentials, err := c.source.Credentials(ctx)
	if err != nil {
		return nil, err
	}
	query := url.Values{}
	if country != "" {
		if !banking.ValidCountry(country) {
			return nil, ErrUnknownBank
		}
		query.Set("country", country)
	}
	var list bankList
	if err := c.call(ctx, credentials, http.MethodGet, "/aspsps", query, nil, &list); err != nil {
		return nil, err
	}
	if len(list.ASPSPs) > maxBanks {
		return nil, ErrResponseTooLarge
	}
	for _, bank := range list.ASPSPs {
		if err := bank.validate(); err != nil {
			return nil, err
		}
	}

	return list.ASPSPs, nil
}

type authorizationRequest struct {
	Access      authorizationAccess `json:"access"`
	ASPSP       authorizationASPSP  `json:"aspsp"`
	State       string              `json:"state"`
	RedirectURL string              `json:"redirect_url"`
	PSUType     string              `json:"psu_type"`
}

type authorizationAccess struct {
	ValidUntil string `json:"valid_until"`
}

type authorizationASPSP struct {
	Name    string `json:"name"`
	Country string `json:"country"`
}

// authorize asks Enable Banking for the bank authorization URL the admin browser opens. It stays
// package-internal: starting an authorization is an admin-UI action that goes through the service.
func (c *Client) authorize(ctx context.Context, request authorizationRequest) (string, error) {
	credentials, err := c.source.Credentials(ctx)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(request)
	if err != nil {
		return "", ErrMalformedResponse
	}
	var response authorizationResponse
	if err := c.call(ctx, credentials, http.MethodPost, "/auth", nil, body, &response); err != nil {
		return "", err
	}
	authorizationURL, err := url.Parse(response.URL)
	if err != nil || authorizationURL.Scheme != "https" || authorizationURL.Host == "" ||
		!banking.ValidText(response.URL, 2048) {
		return "", ErrMalformedResponse
	}

	return authorizationURL.String(), nil
}

// CreateSession exchanges the callback authorization code for a session and its accounts.
func (c *Client) CreateSession(ctx context.Context, code string) (Session, error) {
	credentials, err := c.source.Credentials(ctx)
	if err != nil {
		return Session{}, err
	}
	body, err := json.Marshal(map[string]string{"code": code})
	if err != nil {
		return Session{}, ErrMalformedResponse
	}
	var session Session
	if err := c.call(ctx, credentials, http.MethodPost, "/sessions", nil, body, &session); err != nil {
		return Session{}, err
	}
	normalizeAccountMetadata(session.Accounts)
	if err := session.validate(); err != nil {
		return Session{}, err
	}

	return session, nil
}
