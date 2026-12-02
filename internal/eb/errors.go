// Package eb owns Enable Banking credential custody, request signing, the bounded API client, and
// the admin-only authorization lifecycle. Nothing in this package renders or logs provider payloads.
package eb

import (
	"errors"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

// Provider-facing failure classes live in the provider-neutral core; these aliases keep every
// existing errors.Is check and caller compiling unchanged.
var (
	ErrNotConfigured      = banking.ErrNotConfigured
	ErrInvalidCredential  = banking.ErrInvalidCredential
	ErrConsentExpired     = banking.ErrConsentExpired
	ErrRateLimited        = banking.ErrRateLimited
	ErrUnsupportedPeriod  = banking.ErrUnsupportedPeriod
	ErrBankRejectedAccess = banking.ErrBankRejectedAccess
	ErrBankUnavailable    = banking.ErrBankUnavailable
	ErrNetwork            = banking.ErrNetwork
	ErrResponseTooLarge   = banking.ErrResponseTooLarge
	ErrMalformedResponse  = banking.ErrMalformedResponse
	ErrNoAccounts         = banking.ErrNoAccounts

	ErrConnectionNotFound     = banking.ErrConnectionNotFound
	ErrConnectionDisconnected = banking.ErrConnectionDisconnected
)

// Local input and lifecycle failures.
var (
	ErrInvalidApplicationID = errors.New("application ID is invalid")
	ErrInvalidKey           = errors.New("application key is invalid")
	ErrBaseURLRequired      = errors.New("connector base URL is not configured")
	ErrUnknownBank          = errors.New("bank is not in the Enable Banking catalog")
	ErrInvalidAuthorization = errors.New("authorization state is invalid, expired, or already used")
)

// FailureClass maps an error onto the coarse, non-sensitive class used by the dashboard and by
// operational events. Unknown errors collapse to "internal" rather than exposing their text.
func FailureClass(err error) string { return banking.FailureClass(err) }

// IsProviderFailure reports whether an error came from the provider boundary rather than from
// connector state, so callers can pick a generic provider message.
func IsProviderFailure(err error) bool { return banking.IsProviderFailure(err) }
