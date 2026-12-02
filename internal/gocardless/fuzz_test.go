package gocardless

import (
	"encoding/json"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

// FuzzProviderResponse drives the decode-and-validate path for every GoCardless response that
// carries bank, account, or transaction shapes, including the tolerant decimalText and
// flexibleInt decoders. Anything that decodes must satisfy every cap; anything else must reject
// without panicking.
func FuzzProviderResponse(f *testing.F) {
	f.Add(institutionsFixture)
	f.Add(detailsFixture)
	f.Add(transactionsFixture)
	f.Add(`[{"id":"I","name":"n","transaction_total_days":90,"max_access_valid_for_days":"180","countries":["LU"]}]`)
	f.Add(`{"transactions":{"booked":[{"transactionAmount":{"amount":12.50,"currency":"EUR"}},` +
		`{"transactionAmount":{"amount":-0.00,"currency":"EUR"}}]}}`)
	f.Add(`{"id":"r","status":"LN","accounts":["a"],"link":"https://l","agreement":"g"}`)
	f.Add(`{"summary":"s","detail":"d","type":"t","status_code":409,"status":"PROCESSING"}`)
	f.Add(`{}`)
	f.Add(`[]`)
	f.Add(``)

	f.Fuzz(func(t *testing.T, content string) {
		var entries []json.RawMessage
		if err := json.Unmarshal([]byte(content), &entries); err == nil {
			if institutions, err := decodeInstitutions(entries); err == nil {
				if len(institutions) > maxInstitutions {
					t.Fatalf("accepted %d institutions", len(institutions))
				}
				for _, institution := range institutions {
					if institution.ID == "" || len(institution.Countries) > maxInstitutionCountries {
						t.Fatalf("accepted institution %+v", institution)
					}
					for _, days := range []flexibleInt{institution.TransactionTotalDays, institution.MaxAccessValidDays} {
						if value, present := days.Value(); present && (value < 0 || value > maxInstitutionDays) {
							t.Fatalf("accepted %d days", value)
						}
					}
				}
			}
		}

		var requisition Requisition
		if err := json.Unmarshal([]byte(content), &requisition); err == nil {
			if err := requisition.validate(); err == nil {
				if requisition.ID == "" || len(requisition.Accounts) > maxAccounts {
					t.Fatalf("accepted requisition %+v", requisition)
				}
			}
		}

		var agreement Agreement
		if err := json.Unmarshal([]byte(content), &agreement); err == nil {
			if err := agreement.validate(); err == nil {
				if agreement.MaxHistoricalDays < 1 || agreement.MaxHistoricalDays > maxAgreementDays {
					t.Fatalf("accepted %d historical days", agreement.MaxHistoricalDays)
				}
			}
		}

		var details AccountDetails
		if err := json.Unmarshal([]byte(content), &details); err == nil {
			if err := details.validate(); err == nil {
				if !banking.ValidText(details.Account.Name, maxDisplayText) ||
					!banking.ValidText(details.Account.IBAN, maxIdentifierLength) {
					t.Fatalf("accepted details %+v", details)
				}
			}
		}

		var metadata AccountMetadata
		if err := json.Unmarshal([]byte(content), &metadata); err == nil {
			_ = metadata.validate()
		}

		// Transaction rows are carried through as reported; their content is judged during
		// normalization. Decoding must never panic, and an accepted response honors the row cap.
		var page Transactions
		if err := json.Unmarshal([]byte(content), &page); err == nil {
			if err := page.validate(); err == nil &&
				len(page.Booked())+page.PendingCount() > maxTransactions {
				t.Fatalf("accepted %d rows", len(page.Booked())+page.PendingCount())
			}
		}

		var body errorBody
		_ = json.Unmarshal([]byte(content), &body)
	})
}
