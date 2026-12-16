package banking

import (
	"errors"
	"fmt"
	"testing"
)

func TestFailureClass(t *testing.T) {
	cases := []struct {
		err      error
		class    string
		provider bool
	}{
		{nil, "ok", false},
		{ErrNotConfigured, "not_configured", false},
		{ErrInvalidCredential, "credentials", true},
		{ErrConsentExpired, "consent_expired", true},
		{ErrRateLimited, "rate_limited", true},
		{ErrUnsupportedPeriod, "unsupported_period", true},
		{ErrBankRejectedAccess, "bank_not_supported", true},
		{ErrBankUnavailable, "bank_unavailable", true},
		{ErrNetwork, "network", true},
		{ErrResponseTooLarge, "response_too_large", true},
		{ErrMalformedResponse, "malformed_response", true},
		{ErrNoAccounts, "no_accounts", true},
		{ErrUsageLimit, "usage_limit", true},
		{errors.New("unrelated"), "internal", false},
	}
	for _, tc := range cases {
		if got := FailureClass(tc.err); got != tc.class {
			t.Errorf("FailureClass(%v) = %q, want %q", tc.err, got, tc.class)
		}
		if got := IsProviderFailure(tc.err); got != tc.provider {
			t.Errorf("IsProviderFailure(%v) = %v, want %v", tc.err, got, tc.provider)
		}
		if tc.err == nil {
			continue
		}
		wrapped := fmt.Errorf("context: %w", tc.err)
		if got := FailureClass(wrapped); got != tc.class {
			t.Errorf("FailureClass(wrapped %v) = %q, want %q", tc.err, got, tc.class)
		}
		if got := IsProviderFailure(wrapped); got != tc.provider {
			t.Errorf("IsProviderFailure(wrapped %v) = %v, want %v", tc.err, got, tc.provider)
		}
	}
}
