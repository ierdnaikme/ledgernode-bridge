package envelope

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

var (
	exportPayloadFields = fieldSet(
		"schema_version", "export_id", "created_at", "accounts", "transactions",
	)
	exportAccountFields         = fieldSet("source_account_key", "name", "currency", "iban_masked", "balance")
	exportBalanceFields         = fieldSet("amount", "credit_debit", "currency", "reference_date", "kind")
	requiredExportAccountFields = fieldSet("source_account_key", "name", "currency")
	transactionFields           = fieldSet(
		"source_account_key", "entry_reference", "booking_date", "value_date", "amount",
		"currency", "credit_debit", "status", "remittance_information", "counterparty_name",
		"source_content_digest",
	)
	// supersedes_digest is optional, so it is allowed but not required.
	allowedTransactionFields = fieldSet(
		"source_account_key", "entry_reference", "booking_date", "value_date", "amount",
		"currency", "credit_debit", "status", "remittance_information", "counterparty_name",
		"source_content_digest", "supersedes_digest",
	)
	transactionContentFields = fieldSet(
		"source_account_key", "entry_reference", "booking_date", "value_date", "amount",
		"currency", "credit_debit", "status", "remittance_information", "counterparty_name",
	)
)

// ParseExportPayload applies the complete normative JSON shape and semantic validation. It rejects
// duplicate or unknown fields at every object level and distinguishes absent required nullable
// properties from properties explicitly set to null.
func ParseExportPayload(input []byte) (ExportPayload, error) {
	var payload ExportPayload
	if err := json.Unmarshal(input, &payload); err != nil {
		return ExportPayload{}, fail("decode export payload", CodePayloadBinding, err)
	}
	if err := payload.Validate(); err != nil {
		return ExportPayload{}, err
	}

	return payload, nil
}

func (p *ExportPayload) UnmarshalJSON(input []byte) error {
	fields, err := decodeJSONObject(input, exportPayloadFields, exportPayloadFields)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(fields["schema_version"], &p.SchemaVersion); err != nil {
		return fmt.Errorf("decode schema_version: %w", err)
	}
	if err := decodeString(fields["export_id"], &p.ExportID); err != nil {
		return fmt.Errorf("decode export_id: %w", err)
	}
	if err := decodeString(fields["created_at"], &p.CreatedAt); err != nil {
		return fmt.Errorf("decode created_at: %w", err)
	}
	if err := decodeArray(fields["accounts"], &p.Accounts); err != nil {
		return fmt.Errorf("decode accounts: %w", err)
	}
	if err := decodeArray(fields["transactions"], &p.Transactions); err != nil {
		return fmt.Errorf("decode transactions: %w", err)
	}

	return nil
}

func (a *ExportAccount) UnmarshalJSON(input []byte) error {
	fields, err := decodeJSONObject(input, exportAccountFields, requiredExportAccountFields)
	if err != nil {
		return err
	}
	if err := decodeString(fields["source_account_key"], &a.SourceAccountKey); err != nil {
		return fmt.Errorf("decode source_account_key: %w", err)
	}
	if err := decodeString(fields["name"], &a.Name); err != nil {
		return fmt.Errorf("decode name: %w", err)
	}
	if err := decodeString(fields["currency"], &a.Currency); err != nil {
		return fmt.Errorf("decode currency: %w", err)
	}
	a.IBANMasked = ""
	if raw, present := fields["iban_masked"]; present {
		if err := decodeString(raw, &a.IBANMasked); err != nil {
			return fmt.Errorf("decode iban_masked: %w", err)
		}
	}
	a.Balance = nil
	if raw, present := fields["balance"]; present {
		var balance ExportBalance
		if err := balance.UnmarshalJSON(raw); err != nil {
			return fmt.Errorf("decode balance: %w", err)
		}
		a.Balance = &balance
	}

	return nil
}

func (b *ExportBalance) UnmarshalJSON(input []byte) error {
	fields, err := decodeJSONObject(input, exportBalanceFields, exportBalanceFields)
	if err != nil {
		return err
	}
	for name, destination := range map[string]*string{
		"amount":         &b.Amount,
		"credit_debit":   &b.CreditDebit,
		"currency":       &b.Currency,
		"reference_date": &b.ReferenceDate,
		"kind":           &b.Kind,
	} {
		if err := decodeString(fields[name], destination); err != nil {
			return fmt.Errorf("decode %s: %w", name, err)
		}
	}

	return nil
}

func decodeExportTransaction(input []byte) (ExportTransaction, error) {
	fields, err := decodeJSONObject(input, allowedTransactionFields, transactionFields)
	if err != nil {
		return ExportTransaction{}, err
	}
	content, err := decodeTransactionContent(fields)
	if err != nil {
		return ExportTransaction{}, err
	}
	var digest string
	if err := decodeString(fields["source_content_digest"], &digest); err != nil {
		return ExportTransaction{}, fmt.Errorf("decode source_content_digest: %w", err)
	}

	transaction := ExportTransaction{Content: content, Digest: digest}
	if raw, present := fields["supersedes_digest"]; present {
		// Absent, never null and never empty: an empty string would be indistinguishable from absent.
		if err := decodeString(raw, &transaction.SupersedesDigest); err != nil {
			return ExportTransaction{}, fmt.Errorf("decode supersedes_digest: %w", err)
		}
		if transaction.SupersedesDigest == "" {
			return ExportTransaction{}, errors.New("supersedes_digest is empty")
		}
	}

	return transaction, nil
}

func (c *TransactionContent) UnmarshalJSON(input []byte) error {
	fields, err := decodeJSONObject(input, transactionContentFields, transactionContentFields)
	if err != nil {
		return err
	}
	decoded, err := decodeTransactionContent(fields)
	if err != nil {
		return err
	}
	*c = decoded

	return nil
}

func decodeTransactionContent(fields map[string]json.RawMessage) (TransactionContent, error) {
	var content TransactionContent
	for name, destination := range map[string]*string{
		"source_account_key": &content.SourceAccountKey,
		"booking_date":       &content.BookingDate,
		"amount":             &content.Amount,
		"currency":           &content.Currency,
		"credit_debit":       &content.CreditDebit,
		"status":             &content.Status,
	} {
		if err := decodeString(fields[name], destination); err != nil {
			return TransactionContent{}, fmt.Errorf("decode %s: %w", name, err)
		}
	}
	var err error
	if content.EntryReference, err = decodeNullableString(fields["entry_reference"]); err != nil {
		return TransactionContent{}, fmt.Errorf("decode entry_reference: %w", err)
	}
	if content.ValueDate, err = decodeNullableString(fields["value_date"]); err != nil {
		return TransactionContent{}, fmt.Errorf("decode value_date: %w", err)
	}
	if err := decodeArray(fields["remittance_information"], &content.RemittanceInformation); err != nil {
		return TransactionContent{}, fmt.Errorf("decode remittance_information: %w", err)
	}
	if content.CounterpartyName, err = decodeNullableString(fields["counterparty_name"]); err != nil {
		return TransactionContent{}, fmt.Errorf("decode counterparty_name: %w", err)
	}

	return content, nil
}

func decodeJSONObject(
	input []byte,
	allowed map[string]struct{},
	required map[string]struct{},
) (map[string]json.RawMessage, error) {
	if !utf8.Valid(input) {
		return nil, errors.New("JSON is not valid UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(input))
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if delimiter, ok := token.(json.Delim); !ok || delimiter != '{' {
		return nil, errors.New("JSON value is not an object")
	}
	fields := make(map[string]json.RawMessage, len(required))
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		name, ok := token.(string)
		if !ok {
			return nil, errors.New("JSON object key is not text")
		}
		if _, known := allowed[name]; !known {
			return nil, fmt.Errorf("unknown field %q", name)
		}
		if _, duplicate := fields[name]; duplicate {
			return nil, fmt.Errorf("duplicate field %q", name)
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return nil, err
		}
		fields[name] = raw
	}
	closing, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if delimiter, ok := closing.(json.Delim); !ok || delimiter != '}' {
		return nil, errors.New("JSON object is not closed")
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return nil, err
	}
	for name := range required {
		if _, present := fields[name]; !present {
			return nil, fmt.Errorf("required field %q is absent", name)
		}
	}

	return fields, nil
}

func decodeString(raw json.RawMessage, destination *string) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("required string is absent")
	}
	if trimmed[0] != '"' {
		return errors.New("required value is not a string")
	}
	if err := json.Unmarshal(trimmed, destination); err != nil {
		return err
	}

	return nil
}

func decodeNullableString(raw json.RawMessage) (*string, error) {
	if len(raw) == 0 {
		return nil, errors.New("required nullable string is absent")
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, err
	}

	return &value, nil
}

func decodeArray(raw json.RawMessage, destination any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return errors.New("required array is absent or null")
	}
	// encoding/json reads a null element as the zero value, so a null string would pass as "".
	var elements []json.RawMessage
	if err := json.Unmarshal(trimmed, &elements); err != nil {
		return err
	}
	for _, element := range elements {
		if bytes.Equal(bytes.TrimSpace(element), []byte("null")) {
			return errors.New("an array element is null")
		}
	}

	return json.Unmarshal(trimmed, destination)
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var trailing any
	err := decoder.Decode(&trailing)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}

	return errors.New("trailing JSON value")
}

func fieldSet(names ...string) map[string]struct{} {
	result := make(map[string]struct{}, len(names))
	for _, name := range names {
		result[name] = struct{}{}
	}

	return result
}
