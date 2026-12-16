package envelope

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ExportAccount is one account in the decrypted payload. `source_account_key` is the only durable
// account identity that crosses the connector boundary; provider UIDs stay in connector state.
type ExportAccount struct {
	SourceAccountKey string `json:"source_account_key"`
	Name             string `json:"name"`
	Currency         string `json:"currency"`
	IBANMasked       string `json:"iban_masked,omitempty"`
	// Balance is the latest booked balance, present only in payload v2 (Phase F, DF1/DF2).
	Balance *ExportBalance `json:"balance,omitempty"`
}

// Payload versions. The envelope header's own version stays SchemaVersion (1) for both: only the
// payload grows. v2 adds the optional per-account balance.
const (
	PayloadVersion1 uint16 = 1
	PayloadVersion2 uint16 = 2

	// BalanceKindBooked is the only balance kind the schema defines.
	BalanceKindBooked = "booked"
)

// ExportBalance is a booked balance as the bank reported it: an unsigned decimal string with its
// credit or debit side. The connector performs no arithmetic on it.
type ExportBalance struct {
	Amount        string `json:"amount"`
	CreditDebit   string `json:"credit_debit"`
	Currency      string `json:"currency"`
	ReferenceDate string `json:"reference_date"`
	Kind          string `json:"kind"`
}

// Validate reports whether the balance meets every rule the phone enforces on one.
func (b ExportBalance) Validate() error { return b.validate() }

func (b ExportBalance) validate() error {
	const op = "validate export balance"
	switch {
	case !validAmount(b.Amount):
		return fail(op, CodePayloadBinding, errors.New("balance amount is not an unsigned decimal"))
	case b.CreditDebit != "credit" && b.CreditDebit != "debit":
		return fail(op, CodePayloadBinding, errors.New("balance credit_debit is not credit or debit"))
	case !validCurrencyCode(b.Currency):
		return fail(op, CodePayloadBinding, errors.New("balance currency is not ISO 4217"))
	case !realCalendarDate(b.ReferenceDate):
		return fail(op, CodePayloadBinding, errors.New("balance reference_date is not a date"))
	case b.Kind != BalanceKindBooked:
		return fail(op, CodePayloadBinding, errors.New("balance kind is not booked"))
	}

	return nil
}

// ExportTransaction pairs the signed source content with its digest. The digest is computed over
// the canonical encoding of the content, never over the JSON, so both implementations agree
// regardless of how either serializes the object.
type ExportTransaction struct {
	Content TransactionContent
	Digest  string
	// SupersedesDigest is the source-content digest the phone knows this row's provisional
	// predecessor by, set when the bank replaced a provisional row with this one. It exists only in
	// payload v2, is never part of Digest, and is empty (omitted from the JSON) when there is none.
	SupersedesDigest string
}

// NewExportTransaction computes the source-content digest for one transaction.
func NewExportTransaction(content TransactionContent) (ExportTransaction, error) {
	digest, err := content.Digest()
	if err != nil {
		return ExportTransaction{}, err
	}

	return ExportTransaction{Content: content, Digest: digest}, nil
}

// MarshalJSON flattens the content beside its digest. The alias drops TransactionContent's own
// marshaller so its fields promote into this object instead of nesting.
func (t ExportTransaction) MarshalJSON() ([]byte, error) {
	type content TransactionContent
	value := content(t.Content)
	if value.RemittanceInformation == nil {
		value.RemittanceInformation = []string{}
	}
	encoded, err := json.Marshal(struct {
		content
		SourceContentDigest string `json:"source_content_digest"`
		SupersedesDigest    string `json:"supersedes_digest,omitempty"`
	}{content: value, SourceContentDigest: t.Digest, SupersedesDigest: t.SupersedesDigest})
	if err != nil {
		return nil, fmt.Errorf("encode export transaction: %w", err)
	}

	return encoded, nil
}

func (t *ExportTransaction) UnmarshalJSON(input []byte) error {
	decoded, err := decodeExportTransaction(input)
	if err != nil {
		return fmt.Errorf("decode export transaction: %w", err)
	}
	*t = decoded

	return nil
}

// ExportPayload is the plaintext inside the envelope, defined by `spec/export-schema.json`.
type ExportPayload struct {
	SchemaVersion uint16              `json:"schema_version"`
	ExportID      string              `json:"export_id"`
	CreatedAt     string              `json:"created_at"`
	Accounts      []ExportAccount     `json:"accounts"`
	Transactions  []ExportTransaction `json:"transactions"`
}

// NewExportPayload builds a payload whose identity fields match the envelope header they will be
// sealed under; the header and payload must agree or the phone rejects the file.
func NewExportPayload(exportID [16]byte, createdAt uint64) (ExportPayload, error) {
	timestamp, err := canonicalTimestamp(createdAt)
	if err != nil {
		return ExportPayload{}, fail("build export payload", CodeTimestamp, err)
	}

	return ExportPayload{
		SchemaVersion: PayloadVersion1,
		ExportID:      FormatUUID(exportID),
		CreatedAt:     timestamp,
		Accounts:      []ExportAccount{},
		Transactions:  []ExportTransaction{},
	}, nil
}

// Validate enforces the schema's caps and cross-references. Both implementations reject an
// oversized or inconsistent export rather than truncating it.
func (p ExportPayload) Validate() error {
	const op = "validate export payload"
	if p.SchemaVersion != PayloadVersion1 && p.SchemaVersion != PayloadVersion2 {
		return fail(op, CodeSchemaVersion, nil)
	}
	if _, err := ParseUUID(p.ExportID); err != nil {
		return fail(op, CodeExportID, err)
	}
	if !validExportTimestamp(p.CreatedAt) {
		return fail(op, CodeTimestamp, errors.New("created_at is not RFC 3339 UTC seconds"))
	}
	if len(p.Accounts) > MaxExportAccounts {
		return fail(op, CodePayloadBinding, errors.New("too many accounts"))
	}
	if p.Accounts == nil {
		return fail(op, CodePayloadBinding, errors.New("accounts is not an array"))
	}
	if len(p.Transactions) > MaxExportTransactions {
		return fail(op, CodePayloadBinding, errors.New("too many transactions"))
	}
	if p.Transactions == nil {
		return fail(op, CodePayloadBinding, errors.New("transactions is not an array"))
	}
	known := make(map[string]struct{}, len(p.Accounts))
	for _, account := range p.Accounts {
		if err := account.validate(); err != nil {
			return err
		}
		if account.Balance != nil && p.SchemaVersion != PayloadVersion2 {
			return fail(op, CodePayloadBinding, errors.New("balance requires payload version 2"))
		}
		if _, duplicate := known[account.SourceAccountKey]; duplicate {
			return fail(op, CodePayloadBinding, errors.New("duplicate account"))
		}
		known[account.SourceAccountKey] = struct{}{}
	}
	for _, transaction := range p.Transactions {
		if err := transaction.Content.Validate(); err != nil {
			return err
		}
		digest, err := transaction.Content.Digest()
		if err != nil {
			return err
		}
		if digest != transaction.Digest {
			return fail(op, CodePayloadBinding, errors.New("source content digest mismatch"))
		}
		if _, referenced := known[transaction.Content.SourceAccountKey]; !referenced {
			return fail(op, CodePayloadBinding, errors.New("transaction references an unknown account"))
		}
		if err := transaction.validateSupersedes(p.SchemaVersion); err != nil {
			return err
		}
	}

	return nil
}

// Marshal validates and encodes the payload for sealing.
func (p ExportPayload) Marshal() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("encode export payload: %w", err)
	}

	return encoded, nil
}

// validateSupersedes enforces the rules for the optional supersedes_digest: payload v2 only,
// lowercase 64-hex, and never the row's own digest.
func (t ExportTransaction) validateSupersedes(schemaVersion uint16) error {
	const op = "validate export transaction"
	switch {
	case t.SupersedesDigest == "":
		return nil
	case schemaVersion != PayloadVersion2:
		return fail(op, CodePayloadBinding, errors.New("supersedes_digest requires payload version 2"))
	case !validLowercaseSHA256(t.SupersedesDigest):
		return fail(op, CodePayloadBinding, errors.New("supersedes_digest is not a lowercase SHA-256"))
	case t.SupersedesDigest == t.Digest:
		return fail(op, CodePayloadBinding, errors.New("supersedes_digest equals the row's own digest"))
	}

	return nil
}

func validLowercaseSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for index := 0; index < len(value); index++ {
		character := value[index]
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}

	return true
}

func (a ExportAccount) validate() error {
	const op = "validate export account"
	if _, err := ParseUUID(a.SourceAccountKey); err != nil {
		return fail(op, CodePayloadBinding, err)
	}
	if a.Name == "" {
		return fail(op, CodePayloadBinding, errors.New("account name is empty"))
	}
	if err := validateText(a.Name, MaxDisplayTextLength); err != nil {
		return fail(op, CodePayloadBinding, err)
	}
	if !validCurrencyCode(a.Currency) {
		return fail(op, CodePayloadBinding, errors.New("currency is not ISO 4217"))
	}
	if err := validateText(a.IBANMasked, MaxMaskedLength); err != nil {
		return fail(op, CodePayloadBinding, err)
	}
	if a.Balance != nil {
		return a.Balance.validate()
	}

	return nil
}

// realCalendarDate is the same rule as every other exported date: the phone rejects the whole
// export for a balance date that is not a real day.
func realCalendarDate(value string) bool { return ValidLocalDate(value) }

// validExportTimestamp accepts only whole-second RFC 3339 UTC, the one form the schema allows.
func validExportTimestamp(value string) bool {
	if len(value) != 20 || value[10] != 'T' || value[19] != 'Z' ||
		value[4] != '-' || value[7] != '-' || value[13] != ':' || value[16] != ':' {
		return false
	}
	for index, character := range []byte(value) {
		switch index {
		case 4, 7, 10, 13, 16, 19:
			continue
		}
		if character < '0' || character > '9' {
			return false
		}
	}
	parsed, err := time.Parse("2006-01-02T15:04:05Z", value)

	return err == nil && parsed.UTC().Format("2006-01-02T15:04:05Z") == value
}
