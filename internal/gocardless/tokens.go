package gocardless

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

const (
	tokenPath = "/api/v2/token/new/" //nolint:gosec // G101: an API route, not a credential.
	// maxTokenLength bounds the access token the provider may return before it is placed in a header.
	maxTokenLength = 4096
	// tokenExpiryMargin retires a cached token slightly early so a request never carries one that
	// expires in flight.
	tokenExpiryMargin = 30 * time.Second
)

// Secrets reads the installed secret ID and secret key at the moment a token is needed. Returning
// ErrNotConfigured means no credentials are installed.
type Secrets func(context.Context) (id, key string, err error)

type tokenRequest struct {
	SecretID  string `json:"secret_id"`
	SecretKey string `json:"secret_key"`
}

// tokenResponse declares only what the connector reads. The refresh token and its expiry are
// deliberately not decoded: an activation is shorter than an access token's life, so there is no
// refresh flow and the refresh token is never held.
type tokenResponse struct {
	Access        string      `json:"access"`
	AccessExpires flexibleInt `json:"access_expires"`
}

func (r tokenResponse) validate() (time.Duration, error) {
	seconds, present := r.AccessExpires.Value()
	if !present || seconds <= 0 || r.Access == "" || len(r.Access) > maxTokenLength ||
		strings.ContainsFunc(r.Access, func(c rune) bool { return c <= ' ' || c >= 0x7f }) {
		return 0, banking.ErrMalformedResponse
	}
	if seconds > int64(24*time.Hour/time.Second)*2 {
		// A lifetime far beyond the documented day is not trusted; it is capped, not rejected.
		seconds = int64(24 * time.Hour / time.Second)
	}

	return time.Duration(seconds) * time.Second, nil
}

// mintToken exchanges the secrets for an access token. The token endpoint is called without a
// bearer token, so the client's own token source is not consulted.
func mintToken(ctx context.Context, client *Client, id, key string) (string, time.Duration, error) {
	body, err := json.Marshal(tokenRequest{SecretID: id, SecretKey: key})
	if err != nil {
		return "", 0, ErrMalformedResponse
	}
	var response tokenResponse
	if err := client.call(ctx, endpointToken, "POST", tokenPath, nil, body, &response); err != nil {
		return "", 0, err
	}
	lifetime, err := response.validate()
	if err != nil {
		return "", 0, err
	}

	return response.Access, lifetime, nil
}

// ValidateSecrets proves a secret ID and key pair against the live token endpoint without caching
// or returning the token. It is used at installation, before anything is stored.
func ValidateSecrets(ctx context.Context, client *Client, id, key string) error {
	_, _, err := mintToken(ctx, client, id, key)

	return err
}

// TokenManager is the in-memory TokenSource for one activation. It mints lazily under a mutex,
// caches the access token until shortly before it expires, and never caches a failure.
type TokenManager struct {
	client  *Client
	secrets Secrets
	now     func() time.Time

	mu      sync.Mutex
	token   string
	expires time.Time
}

// NewTokenManager builds a manager that mints through client, which must be a Client whose own
// token source is never used for the token endpoint.
func NewTokenManager(client *Client, secrets Secrets, now func() time.Time) *TokenManager {
	if now == nil {
		now = time.Now
	}

	return &TokenManager{client: client, secrets: secrets, now: now}
}

// Token returns a valid access token, minting one when none is cached or the cached one expired.
func (m *TokenManager) Token(ctx context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.token != "" && m.now().Before(m.expires) {
		return m.token, nil
	}
	m.token, m.expires = "", time.Time{}
	if m.secrets == nil {
		return "", ErrNotConfigured
	}
	id, key, err := m.secrets(ctx)
	if err != nil {
		return "", err
	}
	token, lifetime, err := mintToken(ctx, m.client, id, key)
	if err != nil {
		return "", err
	}
	m.token = token
	m.expires = m.now().Add(lifetime - tokenExpiryMargin)

	return token, nil
}

// Reset drops the cached access token so the next call mints with whatever secrets are installed
// then. It waits for an in-flight mint, so a token minted from replaced or destroyed secrets is
// never left behind.
func (m *TokenManager) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.token, m.expires = "", time.Time{}
}
