package eb

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

func (c *Client) call(
	ctx context.Context,
	credentials Credentials,
	method, path string,
	query url.Values,
	body []byte,
	destination any,
) error {
	_, err := c.callCounted(ctx, credentials, method, path, query, body, destination)

	return err
}

// callCounted is call that also reports how many response bytes it read, so a paginated caller can
// bound the total across pages and not only each page.
func (c *Client) callCounted(
	ctx context.Context,
	credentials Credentials,
	method, path string,
	query url.Values,
	body []byte,
	destination any,
) (int, error) {
	target := c.baseURL + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	token, err := SignJWT(credentials, c.now())
	if err != nil {
		return 0, err
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return 0, ErrNetwork
	}
	// Every request must stay on the configured Enable Banking origin. Paths and query values are
	// built here from percent-encoded provider identifiers, so this proves that no identifier or
	// cursor can retarget a request at another host.
	if origin, err := originOf(request.URL.String()); err != nil || origin != c.origin {
		return 0, ErrMalformedResponse
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", userAgent)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	content, status, err := c.do(request)
	if err != nil {
		return 0, err
	}
	if status < 200 || status >= 300 {
		// A bank or authorization that does not serve balances answers 401, 403 or 404 here while
		// transactions are fine. That is "no balance", never an expired consent or bad credential.
		if strings.HasSuffix(path, "/balances") &&
			(status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound) {
			return 0, banking.ErrBalanceUnavailable
		}
		return 0, classifyStatus(status, content)
	}
	if destination == nil {
		return len(content), nil
	}
	if err := json.Unmarshal(content, destination); err != nil {
		return 0, ErrMalformedResponse
	}

	return len(content), nil
}

func (c *Client) do(request *http.Request) ([]byte, int, error) {
	// The request URL is necessarily a variable: the Enable Banking origin is configuration, and
	// the test suite points it at a local server. Taint analysis cannot see that `call` has already
	// proven this URL sits on the configured origin, that path segments are percent-encoded to the
	// unreserved set, and that query values are URL-encoded.
	response, err := c.httpClient.Do(request) //nolint:gosec // G704: origin is verified in call().
	if err != nil {
		if errors.Is(err, errRedirectOrigin) {
			return nil, 0, ErrMalformedResponse
		}
		return nil, 0, ErrNetwork
	}
	defer func() { _ = response.Body.Close() }()
	content, err := io.ReadAll(io.LimitReader(response.Body, c.maxResponseBytes+1))
	if err != nil {
		return nil, 0, ErrNetwork
	}
	if int64(len(content)) > c.maxResponseBytes {
		return nil, 0, ErrResponseTooLarge
	}

	return content, response.StatusCode, nil
}

// classifyStatus reduces a failure to one class. The provider body is read for its documented
// `error` code only; no message, detail, or raw body escapes this function.
func classifyStatus(status int, content []byte) error {
	var payload struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(content, &payload); err != nil {
		payload.Error = ""
	}
	switch payload.Error {
	case "AUTHORIZATION_NOT_PROVIDED", "WRONG_CREDENTIALS_PROVIDED", "UNAUTHORIZED_ACCESS":
		return ErrInvalidCredential
	// A session or account the application no longer knows, for example after its key or the
	// application itself was replaced, needs a new authorization just like an expired one. Without
	// these codes, a 400, 404 or 422 would read as an unusable response and tell the owner the bank
	// is unreachable.
	case "EXPIRED_SESSION", "CLOSED_SESSION", "REVOKED_SESSION",
		"SESSION_DOES_NOT_EXIST", "WRONG_SESSION_STATUS", "ACCOUNT_DOES_NOT_EXIST":
		return ErrConsentExpired
	case "ASPSP_RATE_LIMIT_EXCEEDED":
		return ErrRateLimited
	case "WRONG_TRANSACTIONS_PERIOD":
		return ErrUnsupportedPeriod
	case "WRONG_ASPSP_PROVIDED":
		return ErrBankRejectedAccess
	case "ASPSP_TIMEOUT", "ASPSP_ERROR":
		return ErrBankUnavailable
	}
	switch {
	case status == http.StatusUnauthorized:
		return ErrInvalidCredential
	case status == http.StatusForbidden:
		return ErrConsentExpired
	case status == http.StatusTooManyRequests:
		return ErrRateLimited
	case status >= 500:
		return ErrBankUnavailable
	default:
		return ErrMalformedResponse
	}
}
