package eb

import (
	"encoding/json"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

// FuzzProviderResponse drives the decode-and-validate path for the two Enable Banking responses
// that carry account and transaction shapes. Anything that decodes must satisfy every cap;
// anything else must reject without panicking.
func FuzzProviderResponse(f *testing.F) {
	f.Add(`{"session_id":"s","access":{"valid_until":"2026-11-04T15:00:00Z"},` +
		`"accounts":[{"uid":"u","name":"n","currency":"EUR","identification_hash":"h",` +
		`"identification_hashes":["h","h2"],"account_id":{"iban":"FI2112345600000785"}}]}`)
	f.Add(`{"transactions":[{"entry_reference":"a","transaction_amount":{"amount":"1.00",` +
		`"currency":"EUR"},"credit_debit_indicator":"DBIT","status":"BOOK",` +
		`"booking_date":"2026-08-01","remittance_information":["line"],` +
		`"creditor":{"name":"c"},"debtor":{"name":"d"}}],"continuation_key":"k"}`)
	f.Add(`{"accounts":[]}`)
	f.Add(`{}`)
	f.Add(``)

	f.Fuzz(func(t *testing.T, content string) {
		var session Session
		if err := json.Unmarshal([]byte(content), &session); err == nil {
			if err := session.validate(); err == nil {
				if len(session.Accounts) > maxAccounts {
					t.Fatalf("accepted %d accounts", len(session.Accounts))
				}
				for _, account := range session.Accounts {
					if account.UID == "" || len(account.UID) > maxIdentifierLength {
						t.Fatalf("accepted account UID of length %d", len(account.UID))
					}
					if !banking.ValidCurrency(account.Currency) {
						t.Fatalf("accepted currency %q", account.Currency)
					}
					if len(account.Aliases()) > maxAccounts+1 {
						t.Fatalf("accepted %d aliases", len(account.Aliases()))
					}
				}
			}
		}
		// Transaction rows are carried through as reported; their content is judged during
		// normalization. The page decode itself must simply never panic or lose the shape the
		// caller relies on.
		var page transactionsPage
		if err := json.Unmarshal([]byte(content), &page); err == nil {
			if !banking.ValidText(page.ContinuationKey, maxContinuationKey) && page.ContinuationKey == "" {
				t.Fatal("an empty continuation key must always be usable")
			}
		}
	})
}
