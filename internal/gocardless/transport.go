package gocardless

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

// endpointKind names the GoCardless operation a request performs. Error classification depends on
// it: the same status means different things at the token endpoint and at an account endpoint.
type endpointKind int

const (
	endpointToken endpointKind = iota
	endpointInstitutions
	endpointAgreementCreate
	endpointRequisitionCreate
	endpointRequisitionRead
	endpointRequisitionDelete
	endpointAccountMetadata
	endpointAccountDetails
	endpointAccountTransactions
	// endpointInstitution reads one catalog entry; a 404 there means the chosen bank does not exist.
	endpointInstitution
	endpointAgreementDelete
	endpointAccountBalances
)

// call sends one request and decodes a 2xx JSON body into destination. The token endpoint is the
// only call made without a bearer token. Only sentinel errors are returned: no provider body text
// escapes.
func (c *Client) call(
	ctx context.Context,
	kind endpointKind,
	method, path string,
	query url.Values,
	body []byte,
	destination any,
) error {
	target := c.baseURL + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	var bearer string
	if kind != endpointToken {
		if c.source == nil {
			return ErrNotConfigured
		}
		token, err := c.source.Token(ctx)
		if err != nil {
			return err
		}
		bearer = token
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return ErrNetwork
	}
	// Every request must stay on the configured GoCardless origin. Paths and query values are built
	// here from percent-encoded provider identifiers, so this proves that no identifier can
	// retarget a request at another host.
	if origin, err := originOf(request.URL.String()); err != nil || origin != c.origin {
		return ErrMalformedResponse
	}
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", userAgent)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	content, status, err := c.do(request)
	if err != nil {
		return err
	}
	// A 401 at an ordinary endpoint means the cached access token is no longer accepted. Dropping it
	// lets the next call mint a fresh one instead of failing the same way for the rest of the
	// activation. The failed request is not retried, and classification is unchanged.
	if status == http.StatusUnauthorized && kind != endpointToken && kind != endpointAccountBalances {
		if resettable, ok := c.source.(interface{ Reset() }); ok {
			resettable.Reset()
		}
	}
	// Deleting a requisition that is already gone has achieved its purpose, so 404 confirms
	// revocation just as 200 does. Everything else falls through to classification.
	if kind == endpointRequisitionDelete || kind == endpointAgreementDelete {
		if status == http.StatusOK || status == http.StatusNotFound {
			return nil
		}
		// No other 2xx is a documented deletion result, so it cannot confirm revocation.
		if status >= 200 && status < 300 {
			return ErrMalformedResponse
		}
	}
	if status < 200 || status >= 300 {
		return classify(kind, status, content)
	}
	if destination == nil {
		return nil
	}
	if err := json.Unmarshal(content, destination); err != nil {
		return ErrMalformedResponse
	}

	return nil
}

func (c *Client) do(request *http.Request) ([]byte, int, error) {
	// The request URL is necessarily a variable: the GoCardless origin is configuration, and the
	// test suite points it at a local server. `call` has already proven this URL sits on the
	// configured origin, path segments are percent-encoded, and query values are URL-encoded.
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

// errorFields reads only the string fields classification compares. A field that is absent or not
// a string reads as empty, and one odd field never hides the others.
func errorFields(content []byte) errorBody {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(content, &raw); err != nil {
		return errorBody{}
	}
	text := func(name string) string {
		var value string
		if err := json.Unmarshal(raw[name], &value); err != nil {
			return ""
		}

		return strings.TrimSpace(value)
	}

	return errorBody{Summary: text("summary"), Status: text("status")}
}

// classify reduces a non-2xx response to one failure class (the plan's "Error classification"
// table; the first matching row wins). The body is read for the documented summary and the 409
// account status only; no summary, detail, or raw body escapes this function.
func classify(kind endpointKind, status int, content []byte) error {
	body := errorFields(content)
	accountScoped := kind == endpointAccountDetails || kind == endpointAccountTransactions ||
		kind == endpointAccountBalances
	switch {
	case status == http.StatusTooManyRequests:
		return ErrRateLimited
	case kind == endpointToken && (status == http.StatusUnauthorized || status == http.StatusForbidden):
		return ErrInvalidCredential
	case status == http.StatusPaymentRequired:
		return ErrUsageLimit
	case kind == endpointAccountBalances && (status == http.StatusUnauthorized ||
		status == http.StatusForbidden || status == http.StatusNotFound || status == http.StatusConflict):
		// An agreement without the balances scope, or a bank without the endpoint, answers like
		// this while transactions are healthy. It is "no balance", never an expired consent.
		return banking.ErrBalanceUnavailable
	case status == http.StatusUnauthorized && body.Summary == "Invalid token",
		status == http.StatusForbidden && body.Summary == "IP address access denied":
		return ErrInvalidCredential
	case (kind == endpointInstitution && status == http.StatusNotFound) ||
		(kind == endpointInstitutions && status == http.StatusBadRequest):
		return ErrUnknownBank
	case (kind == endpointRequisitionRead || kind == endpointAccountMetadata || accountScoped) &&
		(status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound):
		return ErrConsentExpired
	case accountScoped && status == http.StatusConflict:
		if body.Status == "PROCESSING" || body.Status == "DISCOVERED" {
			return ErrBankUnavailable
		}
		return ErrConsentExpired
	case kind == endpointAccountTransactions && status == http.StatusBadRequest:
		return ErrUnsupportedPeriod
	case (kind == endpointAgreementCreate || kind == endpointRequisitionCreate) &&
		status == http.StatusBadRequest:
		return ErrBankRejectedAccess
	case status >= http.StatusInternalServerError && status <= http.StatusGatewayTimeout:
		return ErrBankUnavailable
	default:
		return ErrMalformedResponse
	}
}
