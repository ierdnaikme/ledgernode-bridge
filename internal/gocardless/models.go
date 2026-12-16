// Package gocardless owns the GoCardless Bank Account Data client, credential custody, and the
// admin-only authorization lifecycle. Nothing in this package renders or logs provider payloads.
package gocardless

import (
	"bytes"
	"encoding/json"
	"strconv"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

// Caps applied to every decoded provider response. These bound how much a provider can make the
// connector hold; per-field content caps for transactions belong to the export schema and are
// enforced during normalization, where an unrepresentable row is counted rather than discarded.
const (
	maxInstitutions = 5000
	maxAccounts     = 64
	// maxInstitutionCountries bounds the countries one catalog entry may list; no bank operates in
	// more than a few dozen, so this only rejects absurd entries.
	maxInstitutionCountries = 64
	maxTransactions         = 50000
	maxIdentifierLength     = 256
	maxDisplayText          = 500
	maxLinkLength           = 2048
	// The OpenAPI bounds both agreement day counts to 1..730.
	maxAgreementDays = 730
	// Institution day counts are strings of digits in the OpenAPI; a century of days is far past
	// anything a bank grants and bounds nothing but absurd values.
	maxInstitutionDays = 36500
)

// GoCardless responses are decoded leniently for unknown fields — the provider adds fields
// without notice — and then strictly validated field by field. Only the fields the connector
// reads are declared; in particular ownerName is deliberately not decoded.

// flexibleInt decodes a day count the OpenAPI declares as a string but that is sometimes sent as a
// JSON integer. An absent, null, or empty value is "not present", which is valid.
type flexibleInt struct {
	value   int64
	present bool
}

// Value reports the day count and whether the provider supplied one.
func (f flexibleInt) Value() (int64, bool) {
	return f.value, f.present
}

func (f *flexibleInt) UnmarshalJSON(data []byte) error {
	*f = flexibleInt{}
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	text := string(trimmed)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		if err := json.Unmarshal(trimmed, &text); err != nil {
			return banking.ErrMalformedResponse
		}
		if text == "" {
			return nil
		}
	}
	if len(text) == 0 || len(text) > 9 {
		return banking.ErrMalformedResponse
	}
	for index := 0; index < len(text); index++ {
		if text[index] < '0' || text[index] > '9' {
			return banking.ErrMalformedResponse
		}
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return banking.ErrMalformedResponse
	}
	*f = flexibleInt{value: value, present: true}

	return nil
}

// decimalText carries a transaction amount as the provider's literal text. It accepts a JSON string
// or a JSON number token, and a number is kept as its source text — never converted through a
// float, because the connector performs no arithmetic on amounts.
type decimalText string

func (d *decimalText) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	switch {
	case bytes.Equal(trimmed, []byte("null")):
		*d = ""
	case len(trimmed) > 0 && trimmed[0] == '"':
		var text string
		if err := json.Unmarshal(trimmed, &text); err != nil {
			return banking.ErrMalformedResponse
		}
		*d = decimalText(text)
	case len(trimmed) > 0 && (trimmed[0] == '-' || (trimmed[0] >= '0' && trimmed[0] <= '9')):
		// The JSON scanner has already proved this is a well-formed number token.
		var number json.Number
		if err := json.Unmarshal(trimmed, &number); err != nil {
			return banking.ErrMalformedResponse
		}
		*d = decimalText(number.String())
	default:
		return banking.ErrMalformedResponse
	}

	return nil
}

// Institution is one bank catalog entry.
type Institution struct {
	ID                   string      `json:"id"`
	Name                 string      `json:"name"`
	BIC                  string      `json:"bic"`
	TransactionTotalDays flexibleInt `json:"transaction_total_days"`
	MaxAccessValidDays   flexibleInt `json:"max_access_valid_for_days"`
	Countries            []string    `json:"countries"`
}

type agreementRequest struct {
	InstitutionID     string   `json:"institution_id"`
	MaxHistoricalDays int      `json:"max_historical_days"`
	AccessValidDays   int      `json:"access_valid_for_days"`
	AccessScope       []string `json:"access_scope"`
}

// Agreement is an end user agreement as the provider granted it.
type Agreement struct {
	ID                string `json:"id"`
	InstitutionID     string `json:"institution_id"`
	MaxHistoricalDays int    `json:"max_historical_days"`
	AccessValidDays   int    `json:"access_valid_for_days"`
	Accepted          string `json:"accepted"`
}

type requisitionRequest struct {
	Redirect      string `json:"redirect"`
	InstitutionID string `json:"institution_id"`
	Agreement     string `json:"agreement"`
	Reference     string `json:"reference,omitempty"`
	UserLanguage  string `json:"user_language,omitempty"`
}

// Requisition is one bank authorization. Status is the provider's two-letter code; interpreting it
// belongs to the authorization lifecycle.
type Requisition struct {
	ID            string   `json:"id"`
	Status        string   `json:"status"`
	Accounts      []string `json:"accounts"`
	Link          string   `json:"link"`
	Agreement     string   `json:"agreement"`
	InstitutionID string   `json:"institution_id"`
}

// AccountMetadata is the account-level record read before details. Its identifiers contribute
// aliases; its status says whether the account is ready to read.
type AccountMetadata struct {
	ID            string `json:"id"`
	Status        string `json:"status"`
	IBAN          string `json:"iban"`
	BBAN          string `json:"bban"`
	InstitutionID string `json:"institution_id"`
}

// DetailsAccount is the `account` object of an account details response. The owner's name is not
// declared and therefore never decoded.
type DetailsAccount struct {
	ResourceID  string `json:"resourceId"`
	IBAN        string `json:"iban"`
	BBAN        string `json:"bban"`
	SCAN        string `json:"scan"`
	MSISDN      string `json:"msisdn"`
	MaskedPAN   string `json:"maskedPan"`
	Currency    string `json:"currency"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	Product     string `json:"product"`
}

// AccountDetails is the account details response.
type AccountDetails struct {
	Account DetailsAccount `json:"account"`
}

// TransactionAmount is the reported amount as the provider's literal text.
type TransactionAmount struct {
	Amount   decimalText `json:"amount"`
	Currency string      `json:"currency"`
}

// Account is a counterparty account identifier block. It is matched, never exported.
type Account struct {
	IBAN string `json:"iban"`
	BBAN string `json:"bban"`
}

// Transaction is one booked or pending entry, exactly as reported. Normalization into the export
// schema lives in internal/fetch. transactionId is read only to guard the superseded-version match
// and internalTransactionId is never read; neither is identity or content.
type Transaction struct {
	TransactionID                          string            `json:"transactionId"`
	CreditorAccount                        Account           `json:"creditorAccount"`
	DebtorAccount                          Account           `json:"debtorAccount"`
	EntryReference                         string            `json:"entryReference"`
	BookingDate                            string            `json:"bookingDate"`
	ValueDate                              string            `json:"valueDate"`
	BookingDateTime                        string            `json:"bookingDateTime"`
	ValueDateTime                          string            `json:"valueDateTime"`
	TransactionAmount                      TransactionAmount `json:"transactionAmount"`
	CreditorName                           string            `json:"creditorName"`
	DebtorName                             string            `json:"debtorName"`
	RemittanceInformationUnstructured      string            `json:"remittanceInformationUnstructured"`
	RemittanceInformationUnstructuredArray []string          `json:"remittanceInformationUnstructuredArray"`
	RemittanceInformationStructured        string            `json:"remittanceInformationStructured"`
}

type transactionLists struct {
	Booked  []Transaction `json:"booked"`
	Pending []Transaction `json:"pending"`
}

// Transactions is the account transactions response.
type Transactions struct {
	Transactions transactionLists `json:"transactions"`
}

// Booked returns the booked rows, the only normalization candidates.
func (t Transactions) Booked() []Transaction {
	return t.Transactions.Booked
}

// PendingCount is the number of pending rows, which are counted and otherwise ignored.
func (t Transactions) PendingCount() int {
	return len(t.Transactions.Pending)
}

// errorBody is the provider's error envelope. Status appears only on the 409 account-state body.
// Nothing decoded here may reach a log, a page, or an export; it exists to classify.
type errorBody struct {
	Summary    string `json:"summary"`
	Detail     string `json:"detail"`
	Type       string `json:"type"`
	StatusCode int    `json:"status_code"`
	Status     string `json:"status"`
}

func (i Institution) validate() error {
	if i.ID == "" || !banking.ValidText(i.ID, 128) {
		return banking.ErrMalformedResponse
	}
	if i.Name == "" || !banking.ValidText(i.Name, maxIdentifierLength) || !banking.ValidText(i.BIC, 32) {
		return banking.ErrMalformedResponse
	}
	if len(i.Countries) > maxInstitutionCountries {
		return banking.ErrMalformedResponse
	}
	for _, country := range i.Countries {
		if !banking.ValidCountry(country) {
			return banking.ErrMalformedResponse
		}
	}
	for _, days := range []flexibleInt{i.TransactionTotalDays, i.MaxAccessValidDays} {
		if value, present := days.Value(); present && value > maxInstitutionDays {
			return banking.ErrMalformedResponse
		}
	}

	return nil
}

// decodeInstitutions bounds a catalog response by its raw entry count, then decodes and validates
// each entry on its own. An entry that fails either step is skipped: one bank with an odd field must
// not hide the rest of the country's catalog. The survivors keep the API's order.
func decodeInstitutions(entries []json.RawMessage) ([]Institution, error) {
	if len(entries) > maxInstitutions {
		return nil, banking.ErrMalformedResponse
	}
	institutions := make([]Institution, 0, len(entries))
	for _, entry := range entries {
		var institution Institution
		if err := json.Unmarshal(entry, &institution); err != nil || institution.validate() != nil {
			continue
		}
		institutions = append(institutions, institution)
	}

	return institutions, nil
}

func (a Agreement) validate() error {
	if a.ID == "" || !banking.ValidText(a.ID, 128) || !banking.ValidText(a.InstitutionID, 128) {
		return banking.ErrMalformedResponse
	}
	if a.MaxHistoricalDays < 1 || a.MaxHistoricalDays > maxAgreementDays ||
		a.AccessValidDays < 1 || a.AccessValidDays > maxAgreementDays {
		return banking.ErrMalformedResponse
	}
	if !banking.ValidText(a.Accepted, 64) {
		return banking.ErrMalformedResponse
	}

	return nil
}

func (r Requisition) validate() error {
	if r.ID == "" || !banking.ValidText(r.ID, 128) || !banking.ValidText(r.Status, 8) {
		return banking.ErrMalformedResponse
	}
	if !banking.ValidText(r.Link, maxLinkLength) || !banking.ValidText(r.Agreement, 128) ||
		!banking.ValidText(r.InstitutionID, 128) {
		return banking.ErrMalformedResponse
	}
	if len(r.Accounts) > maxAccounts {
		return banking.ErrMalformedResponse
	}
	for _, id := range r.Accounts {
		if id == "" || !banking.ValidText(id, 128) {
			return banking.ErrMalformedResponse
		}
	}

	return nil
}

func (m AccountMetadata) validate() error {
	if m.ID == "" || !banking.ValidText(m.ID, 128) || !banking.ValidText(m.Status, 32) {
		return banking.ErrMalformedResponse
	}
	if !banking.ValidText(m.IBAN, maxIdentifierLength) || !banking.ValidText(m.BBAN, maxIdentifierLength) ||
		!banking.ValidText(m.InstitutionID, 128) {
		return banking.ErrMalformedResponse
	}

	return nil
}

func (d AccountDetails) validate() error {
	account := d.Account
	for _, value := range []string{
		account.ResourceID, account.IBAN, account.BBAN, account.SCAN, account.MSISDN, account.MaskedPAN,
	} {
		if !banking.ValidText(value, maxIdentifierLength) {
			return banking.ErrMalformedResponse
		}
	}
	// The currency is deliberately not required to be well formed here: a bank that reports an
	// unusable one falls back to XXX during account building rather than failing the connection.
	if !banking.ValidText(account.Currency, 16) {
		return banking.ErrMalformedResponse
	}
	for _, value := range []string{account.Name, account.DisplayName, account.Product} {
		if !banking.ValidText(value, maxDisplayText) {
			return banking.ErrMalformedResponse
		}
	}

	return nil
}

// validate bounds the row count. Row content is judged during normalization.
func (t Transactions) validate() error {
	if len(t.Transactions.Booked)+len(t.Transactions.Pending) > maxTransactions {
		return banking.ErrMalformedResponse
	}

	return nil
}
