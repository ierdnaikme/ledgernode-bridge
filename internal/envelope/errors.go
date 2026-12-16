package envelope

import (
	"errors"
	"fmt"
)

// ErrorCode is a stable, non-sensitive failure classification shared by tests and vectors.
type ErrorCode string

const (
	CodeTruncatedHeader  ErrorCode = "truncated_header"
	CodeMagic            ErrorCode = "magic"
	CodeContainerVersion ErrorCode = "container_version"
	CodeSchemaVersion    ErrorCode = "schema_version"
	CodeFlags            ErrorCode = "flags"
	CodeKEM              ErrorCode = "kem"
	CodeKDF              ErrorCode = "kdf"
	CodeAEAD             ErrorCode = "aead"
	CodeConnectorID      ErrorCode = "connector_id"
	CodeRecipientKeyID   ErrorCode = "recipient_key_id"
	CodeSigningKeyID     ErrorCode = "signing_key_id"
	CodeExportID         ErrorCode = "export_id"
	CodeTimestamp        ErrorCode = "timestamp"
	CodePayloadLength    ErrorCode = "payload_length"
	CodeEncapsulatedKey  ErrorCode = "encapsulated_key"
	CodeCiphertextLength ErrorCode = "ciphertext_length"
	CodeTotalLength      ErrorCode = "total_length"
	CodeRecipientKey     ErrorCode = "recipient_key"
	CodeSigningKey       ErrorCode = "signing_key"
	CodeSignature        ErrorCode = "signature"
	CodeHPKE             ErrorCode = "hpke"
	CodePayloadBinding   ErrorCode = "payload_binding"
	CodeRandomness       ErrorCode = "randomness"
)

// Error reports a typed failure without embedding attacker-controlled input.
type Error struct {
	Code ErrorCode
	Op   string
	Err  error
}

func (e *Error) Error() string {
	if e.Op == "" {
		return fmt.Sprintf("envelope: %s", e.Code)
	}

	return fmt.Sprintf("envelope: %s: %s", e.Op, e.Code)
}

func (e *Error) Unwrap() error {
	return e.Err
}

// CodeOf returns the stable classification for err, or the empty string for another error type.
func CodeOf(err error) ErrorCode {
	var envelopeError *Error
	if errors.As(err, &envelopeError) {
		return envelopeError.Code
	}

	return ""
}

func fail(op string, code ErrorCode, err error) error {
	return &Error{Code: code, Op: op, Err: err}
}
