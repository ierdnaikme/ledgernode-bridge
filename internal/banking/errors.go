package banking

import "errors"

// Provider-facing failure classes. Callers surface the class only: provider response bodies, error
// messages, and callback query strings never reach a log line, page, or export.
var (
	ErrNotConfigured      = errors.New("the bank data provider credentials are not configured")
	ErrInvalidCredential  = errors.New("the bank data provider rejected the credentials")
	ErrConsentExpired     = errors.New("the bank authorization is no longer valid")
	ErrRateLimited        = errors.New("the bank data provider rate limited the request")
	ErrUnsupportedPeriod  = errors.New("the bank rejected the requested transaction period")
	ErrBankRejectedAccess = errors.New("the bank does not offer this account access type")
	ErrBankUnavailable    = errors.New("the bank could not be reached")
	ErrNetwork            = errors.New("the bank data provider could not be reached")
	ErrResponseTooLarge   = errors.New("the bank data provider response exceeded the size cap")
	ErrMalformedResponse  = errors.New("the bank data provider returned an unusable response")
	ErrNoAccounts         = errors.New("the bank authorization returned no accessible accounts")
	ErrUsageLimit         = errors.New("the bank data provider usage limit was reached")
	// ErrBalanceUnavailable is what the balances endpoint answers when this authorization or bank
	// does not serve balances (a missing scope, a bank without the endpoint). It is deliberately not
	// a consent or credential failure: transactions can be perfectly healthy beside it, and a
	// balance error must never change a connection's state.
	ErrBalanceUnavailable = errors.New("the bank does not serve balances for this account")
)

// FailureClass maps an error onto the coarse, non-sensitive class used by the dashboard and by
// operational events. Unknown errors collapse to "internal" rather than exposing their text.
func FailureClass(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrNotConfigured):
		return "not_configured"
	case errors.Is(err, ErrInvalidCredential):
		return "credentials"
	case errors.Is(err, ErrConsentExpired):
		return "consent_expired"
	case errors.Is(err, ErrRateLimited):
		return "rate_limited"
	case errors.Is(err, ErrUnsupportedPeriod):
		return "unsupported_period"
	case errors.Is(err, ErrBankRejectedAccess):
		return "bank_not_supported"
	case errors.Is(err, ErrBankUnavailable):
		return "bank_unavailable"
	case errors.Is(err, ErrNetwork):
		return "network"
	case errors.Is(err, ErrResponseTooLarge):
		return "response_too_large"
	case errors.Is(err, ErrMalformedResponse):
		return "malformed_response"
	case errors.Is(err, ErrNoAccounts):
		return "no_accounts"
	case errors.Is(err, ErrUsageLimit):
		return "usage_limit"
	case errors.Is(err, ErrBalanceUnavailable):
		return "balance_unavailable"
	case errors.Is(err, ErrUnusableBalance):
		return "unusable_balance"
	default:
		return "internal"
	}
}

// IsProviderFailure reports whether an error came from the provider boundary rather than from
// connector state, so callers can pick a generic provider message.
func IsProviderFailure(err error) bool {
	for _, candidate := range []error{
		ErrInvalidCredential, ErrConsentExpired, ErrRateLimited, ErrUnsupportedPeriod,
		ErrBankRejectedAccess, ErrBankUnavailable, ErrNetwork, ErrResponseTooLarge,
		ErrMalformedResponse, ErrNoAccounts, ErrUsageLimit,
	} {
		if errors.Is(err, candidate) {
			return true
		}
	}

	return false
}
