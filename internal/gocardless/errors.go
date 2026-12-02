package gocardless

import (
	"errors"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

// Provider-facing failure classes live in the provider-neutral core; these aliases keep this
// package's errors.Is checks identical to the Enable Banking ones.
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
	ErrUsageLimit         = banking.ErrUsageLimit
	ErrConnectionNotFound = banking.ErrConnectionNotFound
)

// ErrUnknownBank reports an institution selection that is malformed or not in the live catalog.
var ErrUnknownBank = errors.New("bank is not in the GoCardless catalog")

// ErrBaseURLRequired reports that no connector base URL is configured, so no callback URL exists.
var ErrBaseURLRequired = errors.New("connector base URL is not configured")

// ErrInvalidAuthorization reports a callback state that is malformed, unknown, expired, already
// used, or stored for another provider.
var ErrInvalidAuthorization = errors.New("authorization state is invalid, expired, or already used")

// ErrNotLinked reports a requisition whose user has not finished linking the bank.
var ErrNotLinked = errors.New("bank authorization was not completed")
