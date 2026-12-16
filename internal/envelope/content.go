package envelope

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Source-content digest constants. The encoding is normative in
// `spec/export-schema.json` under `x-ledgernode-source-content-digest` and is implemented
// identically on iOS; a mismatch rejects the envelope.
const (
	SourceContentDomain = "LN-SOURCE-CONTENT-v1"

	MaxExportAccounts       = 64
	MaxExportTransactions   = 50000
	MaxDisplayTextLength    = 500
	MaxMaskedLength         = 64
	MaxAmountLength         = 32
	MaxRemittanceLines      = 20
	MaxRemittanceLineLength = 1000
)

// nullFrame marks an absent optional field. It can never collide with a real length because every
// field is capped far below it.
const nullFrame = uint32(0xffffffff)

// TransactionContent is the signed source content of one exported transaction: every payload field
// except the digest itself. Optional fields are pointers so that absent and empty stay distinct in
// the canonical encoding.
type TransactionContent struct {
	SourceAccountKey      string   `json:"source_account_key"`
	EntryReference        *string  `json:"entry_reference"`
	BookingDate           string   `json:"booking_date"`
	ValueDate             *string  `json:"value_date"`
	Amount                string   `json:"amount"`
	Currency              string   `json:"currency"`
	CreditDebit           string   `json:"credit_debit"`
	Status                string   `json:"status"`
	RemittanceInformation []string `json:"remittance_information"`
	CounterpartyName      *string  `json:"counterparty_name"`
}

// MarshalJSON keeps the export payload schema-valid by construction: `remittance_information` is a
// required array, so an absent list encodes as `[]` rather than `null`.
func (c TransactionContent) MarshalJSON() ([]byte, error) {
	type payload TransactionContent
	value := payload(c)
	if value.RemittanceInformation == nil {
		value.RemittanceInformation = []string{}
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode transaction content: %w", err)
	}

	return encoded, nil
}

// Validate enforces the export schema's shape and caps. Both implementations reject; neither
// truncates.
func (c TransactionContent) Validate() error {
	const op = "validate transaction content"
	if _, err := ParseUUID(c.SourceAccountKey); err != nil {
		return fail(op, CodePayloadBinding, err)
	}
	if err := validateOptionalText(c.EntryReference, MaxDisplayTextLength); err != nil {
		return fail(op, CodePayloadBinding, err)
	}
	if !ValidLocalDate(c.BookingDate) {
		return fail(op, CodePayloadBinding, errors.New("booking date is not YYYY-MM-DD"))
	}
	if c.ValueDate != nil && !ValidLocalDate(*c.ValueDate) {
		return fail(op, CodePayloadBinding, errors.New("value date is not YYYY-MM-DD"))
	}
	if !validAmount(c.Amount) {
		return fail(op, CodePayloadBinding, errors.New("amount is not an unsigned decimal string"))
	}
	if !validCurrencyCode(c.Currency) {
		return fail(op, CodePayloadBinding, errors.New("currency is not ISO 4217"))
	}
	if c.CreditDebit != "credit" && c.CreditDebit != "debit" {
		return fail(op, CodePayloadBinding, errors.New("credit_debit is not credit or debit"))
	}
	if c.Status != "booked" {
		return fail(op, CodePayloadBinding, errors.New("status is not booked"))
	}
	if len(c.RemittanceInformation) > MaxRemittanceLines {
		return fail(op, CodePayloadBinding, errors.New("too many remittance lines"))
	}
	for _, line := range c.RemittanceInformation {
		if err := validateText(line, MaxRemittanceLineLength); err != nil {
			return fail(op, CodePayloadBinding, err)
		}
	}
	if err := validateOptionalText(c.CounterpartyName, MaxDisplayTextLength); err != nil {
		return fail(op, CodePayloadBinding, err)
	}

	return nil
}

// Canonical returns the exact bytes hashed for the source-content digest: the domain string
// followed by every signed field in schema order, each length-prefixed.
func (c TransactionContent) Canonical() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	encoded := make([]byte, 0, 256)
	encoded = append(encoded, []byte(SourceContentDomain)...)
	encoded = appendFrame(encoded, c.SourceAccountKey)
	encoded = appendOptionalFrame(encoded, c.EntryReference)
	encoded = appendFrame(encoded, c.BookingDate)
	encoded = appendOptionalFrame(encoded, c.ValueDate)
	encoded = appendFrame(encoded, c.Amount)
	encoded = appendFrame(encoded, c.Currency)
	encoded = appendFrame(encoded, c.CreditDebit)
	encoded = appendFrame(encoded, c.Status)
	encoded = appendUint32(encoded, uint32(len(c.RemittanceInformation))) //nolint:gosec // The cap above keeps this far below uint32.
	for _, line := range c.RemittanceInformation {
		encoded = appendFrame(encoded, line)
	}
	encoded = appendOptionalFrame(encoded, c.CounterpartyName)

	return encoded, nil
}

// Digest returns the lowercase hex SHA-256 over the canonical encoding.
func (c TransactionContent) Digest() (string, error) {
	canonical, err := c.Canonical()
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(canonical)

	return hex.EncodeToString(digest[:]), nil
}

func appendFrame(destination []byte, value string) []byte {
	destination = appendUint32(destination, uint32(len(value))) //nolint:gosec // Callers validate every field length against its cap first.

	return append(destination, []byte(value)...)
}

func appendOptionalFrame(destination []byte, value *string) []byte {
	if value == nil {
		return appendUint32(destination, nullFrame)
	}

	return appendFrame(destination, *value)
}

func appendUint32(destination []byte, value uint32) []byte {
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], value)

	return append(destination, encoded[:]...)
}

func validateOptionalText(value *string, limit int) error {
	if value == nil {
		return nil
	}

	return validateText(*value, limit)
}

// validateText requires UTF-8 in Normalization Form C. Producers normalize once, at ingestion, so
// the bytes both implementations hash are the bytes both implementations received.
func validateText(value string, limit int) error {
	if !utf8.ValidString(value) {
		return errors.New("text is not valid UTF-8")
	}
	if utf8.RuneCountInString(value) > limit {
		return errors.New("text exceeds its cap")
	}
	if !norm.NFC.IsNormalString(value) {
		return errors.New("text is not NFC normalized")
	}

	return nil
}

// ValidLocalDate reports whether value is a real calendar date written YYYY-MM-DD in the years
// 0001-9999. It is the phone's rule (`LNXPayloadDecoder.isDate`, `CoreLocalDate`): the phone
// rejects the whole export when one date is not a real day, so 2026-02-30 is refused here, at
// ingestion, and at export rather than stored and re-served forever (review F-19).
func ValidLocalDate(value string) bool {
	if len(value) != 10 || value[4] != '-' || value[7] != '-' {
		return false
	}
	for index, character := range []byte(value) {
		if index == 4 || index == 7 {
			continue
		}
		if character < '0' || character > '9' {
			return false
		}
	}
	if value[:4] == "0000" {
		return false
	}
	parsed, err := time.Parse("2006-01-02", value)

	return err == nil && parsed.Format("2006-01-02") == value
}

// validAmount accepts the unsigned decimal strings the schema allows. The connector never performs
// monetary arithmetic; minor-unit conversion is the phone's job.
func validAmount(value string) bool {
	if value == "" || len(value) > MaxAmountLength {
		return false
	}
	digits := 0
	decimals := 0
	separators := 0
	for _, character := range []byte(value) {
		switch {
		case character >= '0' && character <= '9':
			if separators == 1 {
				decimals++
			} else {
				digits++
			}
		case character == '.':
			separators++
			if separators > 1 || digits == 0 {
				return false
			}
		default:
			return false
		}
	}

	return digits > 0 && (separators == 0 || decimals > 0)
}

func validCurrencyCode(value string) bool {
	if len(value) != 3 {
		return false
	}
	for _, character := range []byte(value) {
		if character < 'A' || character > 'Z' {
			return false
		}
	}

	return true
}
