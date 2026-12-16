package gocardless

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultBaseURL is the production GoCardless Bank Account Data API origin.
	DefaultBaseURL = "https://bankaccountdata.gocardless.com"
	// DefaultMaxResponseBytes is the hard per-response cap; over-cap is an error, not a truncation.
	// It is larger than Enable Banking's because the transactions endpoint is unpaginated.
	DefaultMaxResponseBytes = 16 << 20
	defaultRequestTimeout   = 30 * time.Second
	userAgent               = "lnbridge"
)

var errRedirectOrigin = errors.New("redirect left the configured GoCardless origin")

// TokenSource supplies the bearer access token for one request. The token endpoint itself is
// called without one.
type TokenSource interface {
	Token(context.Context) (string, error)
}

type ClientConfig struct {
	BaseURL          string
	HTTPClient       *http.Client
	MaxResponseBytes int64
}

// Client is the bounded GoCardless API client. Every call is unattended background traffic.
type Client struct {
	baseURL          string
	origin           string
	httpClient       *http.Client
	source           TokenSource
	maxResponseBytes int64
}

func NewClient(source TokenSource, config ClientConfig) *Client {
	if config.BaseURL == "" {
		config.BaseURL = DefaultBaseURL
	}
	if config.HTTPClient == nil {
		config.HTTPClient = &http.Client{Timeout: defaultRequestTimeout}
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
