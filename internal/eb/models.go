package eb

import (
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

// Caps applied to every decoded provider response. These bound how much a provider can make the
// connector hold; per-field content caps belong to the export schema and are enforced during
// normalization, where an unrepresentable row is counted rather than discarded.
const (
	maxAccounts         = 64
	maxBanks            = 5000
	maxTransactions     = 50000
	maxTransactionPages = 200
	// maxTransactionBytes bounds the raw bytes of every page of one account's transactions
	// together. 200 pages at the 8 MiB response cap would retain about 1.6 GiB against a 2 GiB
	// container limit; 64 MiB still allows over 1 KiB a row at the 50 000-row cap.
	maxTransactionBytes = 64 << 20
	maxIdentifierLength = 256
	maxDisplayText      = 500
	// Continuation keys are opaque provider cursors, not identifiers: OP returns a signed
	// base64 payload of ~370 characters. The bound exists to keep a request line sane, not to
	// describe a shape, so it is generous.
	maxContinuationKey = 4096
)

// Enable Banking responses are decoded leniently for unknown fields — the provider adds fields
// without notice — and then strictly validated field by field. Strict decoding belongs to the
// connector's own wire formats, where reject-on-unknown is the correct behavior.

// Application is the caller's own Enable Banking application, used to validate credentials.
type Application struct {
	Name         string   `json:"name"`
	Environment  string   `json:"environment"`
	Active       *bool    `json:"active"`
	RedirectURLs []string `json:"redirect_urls"`
}

// Bank is one ASPSP catalog entry.
type Bank struct {
	Name                   string   `json:"name"`
	Country                string   `json:"country"`
	PSUTypes               []string `json:"psu_types"`
	MaximumConsentValidity *int64   `json:"maximum_consent_validity"`
}

// AccessType is the PSU type to request for this bank. Many banks list only one: Nordea First Card
// and Nordea Corporate are business-only, and asking for personal access gets the whole
// authorization rejected. A bank that publishes no types is treated as personal, which is what the
// catalog implied before the field was read.
func (b Bank) AccessType() (string, error) {
	if len(b.PSUTypes) == 0 {
		return psuTypePersonal, nil
	}
	for _, candidate := range b.PSUTypes {
		if candidate == psuTypePersonal {
			return psuTypePersonal, nil
		}
	}
	for _, candidate := range b.PSUTypes {
		if candidate == psuTypeBusiness {
			return psuTypeBusiness, nil
		}
	}

	return "", ErrBankRejectedAccess
}

// BusinessOnly reports whether the bank offers business access only, so the picker can say so
// before the operator spends a strong-customer-authentication round finding out.
func (b Bank) BusinessOnly() bool {
	access, err := b.AccessType()

	return err == nil && access == psuTypeBusiness
}

type bankList struct {
	ASPSPs []Bank `json:"aspsps"`
}

type authorizationResponse struct {
	URL string `json:"url"`
}

type accountIdentification struct {
	IBAN string `json:"iban"`
}

// Account is one authorized bank account as Enable Banking reports it. `UID` and the
// identification hashes are mutable provider data used only for reconciliation.
type Account struct {
	UID                  string                `json:"uid"`
	Name                 string                `json:"name"`
	Currency             string                `json:"currency"`
	IdentificationHash   string                `json:"identification_hash"`
	IdentificationHashes []string              `json:"identification_hashes"`
	Identification       accountIdentification `json:"account_id"`
}

type sessionAccess struct {
	ValidUntil string `json:"valid_until"`
}

// Session is the result of exchanging an authorization code.
type Session struct {
	SessionID string        `json:"session_id"`
	Accounts  []Account     `json:"accounts"`
	Access    sessionAccess `json:"access"`
}

// TransactionAmount is the reported amount as a decimal string. The connector never converts it.
type TransactionAmount struct {
	Amount   string `json:"amount"`
	Currency string `json:"currency"`
}

// TransactionParty is a counterparty as the bank reported it.
type TransactionParty struct {
	Name string `json:"name"`
}

// TransactionAccount is a counterparty account identifier block. It is matched to recognize two
// bank versions of one event, never exported.
type TransactionAccount struct {
	IBAN  string `json:"iban"`
	Other struct {
		Identification string `json:"identification"`
	} `json:"other"`
}

// Transaction is one booked or pending entry, exactly as reported. Normalization into the export
// schema lives in internal/fetch.
type Transaction struct {
	EntryReference        string             `json:"entry_reference"`
	TransactionID         string             `json:"transaction_id"`
	Amount                TransactionAmount  `json:"transaction_amount"`
	CreditDebitIndicator  string             `json:"credit_debit_indicator"`
	Status                string             `json:"status"`
	BookingDate           string             `json:"booking_date"`
	ValueDate             string             `json:"value_date"`
	TransactionDate       string             `json:"transaction_date"`
	RemittanceInformation []string           `json:"remittance_information"`
	Creditor              TransactionParty   `json:"creditor"`
	Debtor                TransactionParty   `json:"debtor"`
	CreditorAccount       TransactionAccount `json:"creditor_account"`
	DebtorAccount         TransactionAccount `json:"debtor_account"`
}

type transactionsPage struct {
	Transactions    []Transaction `json:"transactions"`
	ContinuationKey string        `json:"continuation_key"`
}

func (a Application) validate() error {
	if !banking.ValidText(a.Name, maxDisplayText) || !banking.ValidText(a.Environment, 64) {
		return ErrMalformedResponse
	}
	if len(a.RedirectURLs) > 32 {
		return ErrMalformedResponse
	}
	for _, value := range a.RedirectURLs {
		if !banking.ValidText(value, maxIdentifierLength) {
			return ErrMalformedResponse
		}
	}

	return nil
}

func (b Bank) validate() error {
	if b.Name == "" || !banking.ValidText(b.Name, 128) || !banking.ValidCountry(b.Country) {
		return ErrMalformedResponse
	}
	if b.MaximumConsentValidity != nil && *b.MaximumConsentValidity < 0 {
		return ErrMalformedResponse
	}
	if len(b.PSUTypes) > 8 {
		return ErrMalformedResponse
	}
	for _, value := range b.PSUTypes {
		if !banking.ValidText(value, 32) {
			return ErrMalformedResponse
		}
	}

	return nil
}

func (a Account) validate() error {
	if a.UID == "" || !banking.ValidText(a.UID, maxIdentifierLength) {
		return ErrMalformedResponse
	}
	if !banking.ValidText(a.Name, maxDisplayText) || !banking.ValidCurrency(a.Currency) {
		return ErrMalformedResponse
	}
	if !banking.ValidText(a.IdentificationHash, maxIdentifierLength) ||
		!banking.ValidText(a.Identification.IBAN, maxIdentifierLength) {
		return ErrMalformedResponse
	}
	if len(a.IdentificationHashes) > maxAccounts {
		return ErrMalformedResponse
	}
	for _, hash := range a.IdentificationHashes {
		if !banking.ValidText(hash, maxIdentifierLength) {
			return ErrMalformedResponse
		}
	}

	return nil
}

// normalizeAccountMetadata canonicalizes only human-facing account metadata. Provider UIDs and
// identification hashes are opaque identity values and must never be rewritten.
func normalizeAccountMetadata(accounts []Account) {
	for index := range accounts {
		accounts[index].Name = norm.NFC.String(accounts[index].Name)
		accounts[index].Identification.IBAN = norm.NFC.String(accounts[index].Identification.IBAN)
		accounts[index].Name = banking.DisplayName(accounts[index].Name, banking.MaskIdentifier(accounts[index].Identification.IBAN), accounts[index].Currency)
	}
}

// neutral converts the account to the provider-neutral shape shared with reconciliation and
// persistence.
func (a Account) neutral() banking.Account {
	return banking.Account{
		UID:              a.UID,
		Name:             a.Name,
		Currency:         a.Currency,
		MaskedIdentifier: banking.MaskIdentifier(a.Identification.IBAN),
		PrimaryAlias:     a.IdentificationHash,
		Aliases:          a.Aliases(),
	}
}

// Aliases is the deduplicated identification-hash set retained for renewal reconciliation.
func (a Account) Aliases() []string {
	seen := make(map[string]struct{}, len(a.IdentificationHashes)+1)
	aliases := make([]string, 0, len(a.IdentificationHashes)+1)
	for _, hash := range append([]string{a.IdentificationHash}, a.IdentificationHashes...) {
		trimmed := strings.TrimSpace(hash)
		if trimmed == "" {
			continue
		}
		if _, duplicate := seen[trimmed]; duplicate {
			continue
		}
		seen[trimmed] = struct{}{}
		aliases = append(aliases, trimmed)
	}

	return aliases
}

func (s Session) validate() error {
	if s.SessionID == "" || !banking.ValidText(s.SessionID, maxIdentifierLength) {
		return ErrMalformedResponse
	}
	if !banking.ValidText(s.Access.ValidUntil, 64) || len(s.Accounts) > maxAccounts {
		return ErrMalformedResponse
	}
	if len(s.Accounts) == 0 {
		return ErrNoAccounts
	}
	for _, account := range s.Accounts {
		if err := account.validate(); err != nil {
			return err
		}
	}

	return nil
}
