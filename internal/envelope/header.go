package envelope

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	Magic               = "LNIMPORT"
	ContainerVersion    = uint16(1)
	SchemaVersion       = uint16(1)
	Flags               = uint16(0)
	KEMID               = uint16(0x0010)
	KDFID               = uint16(0x0001)
	AEADID              = uint16(0x0002)
	HeaderSize          = 150
	EncapsulatedKeySize = 65
	SignatureSize       = 64
	AEADOverhead        = 16
	MaxCiphertextSize   = 64 * 1024 * 1024
	MaxPayloadSize      = MaxCiphertextSize - AEADOverhead
)

const (
	offsetContainerVersion = 8
	offsetSchemaVersion    = 10
	offsetFlags            = 12
	offsetKEM              = 14
	offsetKDF              = 16
	offsetAEAD             = 18
	offsetConnectorID      = 20
	offsetRecipientKeyID   = 36
	offsetSigningKeyID     = 68
	offsetExportID         = 100
	offsetCreatedAt        = 116
	offsetExpiresAt        = 124
	offsetPayloadSize      = 132
	offsetEncLen           = 140
	offsetCiphertextLen    = 142
)

// Header is the decoded fixed 150-byte LNIMPORT v1 header.
type Header struct {
	ConnectorID     [16]byte
	RecipientKeyID  [32]byte
	SigningKeyID    [32]byte
	ExportID        [16]byte
	CreatedAt       uint64
	ExpiresAt       uint64
	PayloadSize     uint64
	EncapsulatedLen uint16
	CiphertextLen   uint64
}

// Metadata contains the caller-controlled header values used when sealing.
type Metadata struct {
	ConnectorID [16]byte
	ExportID    [16]byte
	CreatedAt   uint64
	ExpiresAt   uint64
}

// ParseHeader validates and decodes the fixed header without slicing any variable-length field.
func ParseHeader(input []byte) (Header, error) {
	const op = "parse header"
	if len(input) < HeaderSize {
		return Header{}, fail(op, CodeTruncatedHeader, nil)
	}

	raw := input[:HeaderSize]
	if string(raw[:len(Magic)]) != Magic {
		return Header{}, fail(op, CodeMagic, nil)
	}
	if binary.BigEndian.Uint16(raw[offsetContainerVersion:]) != ContainerVersion {
		return Header{}, fail(op, CodeContainerVersion, nil)
	}
	if binary.BigEndian.Uint16(raw[offsetSchemaVersion:]) != SchemaVersion {
		return Header{}, fail(op, CodeSchemaVersion, nil)
	}
	if binary.BigEndian.Uint16(raw[offsetFlags:]) != Flags {
		return Header{}, fail(op, CodeFlags, nil)
	}
	if binary.BigEndian.Uint16(raw[offsetKEM:]) != KEMID {
		return Header{}, fail(op, CodeKEM, nil)
	}
	if binary.BigEndian.Uint16(raw[offsetKDF:]) != KDFID {
		return Header{}, fail(op, CodeKDF, nil)
	}
	if binary.BigEndian.Uint16(raw[offsetAEAD:]) != AEADID {
		return Header{}, fail(op, CodeAEAD, nil)
	}

	var header Header
	copy(header.ConnectorID[:], raw[offsetConnectorID:offsetRecipientKeyID])
	copy(header.RecipientKeyID[:], raw[offsetRecipientKeyID:offsetSigningKeyID])
	copy(header.SigningKeyID[:], raw[offsetSigningKeyID:offsetExportID])
	copy(header.ExportID[:], raw[offsetExportID:offsetCreatedAt])
	header.CreatedAt = binary.BigEndian.Uint64(raw[offsetCreatedAt:])
	header.ExpiresAt = binary.BigEndian.Uint64(raw[offsetExpiresAt:])
	header.PayloadSize = binary.BigEndian.Uint64(raw[offsetPayloadSize:])
	header.EncapsulatedLen = binary.BigEndian.Uint16(raw[offsetEncLen:])
	header.CiphertextLen = binary.BigEndian.Uint64(raw[offsetCiphertextLen:])

	if err := header.validate(); err != nil {
		return Header{}, err
	}

	return header, nil
}

func (h Header) validate() error {
	const op = "validate header"
	if allZero(h.ConnectorID[:]) {
		return fail(op, CodeConnectorID, nil)
	}
	if allZero(h.RecipientKeyID[:]) {
		return fail(op, CodeRecipientKeyID, nil)
	}
	if allZero(h.SigningKeyID[:]) {
		return fail(op, CodeSigningKeyID, nil)
	}
	if allZero(h.ExportID[:]) {
		return fail(op, CodeExportID, nil)
	}
	if h.ExpiresAt < h.CreatedAt {
		return fail(op, CodeTimestamp, nil)
	}
	if h.PayloadSize > MaxPayloadSize {
		return fail(op, CodePayloadLength, nil)
	}
	if h.EncapsulatedLen != EncapsulatedKeySize {
		return fail(op, CodeEncapsulatedKey, nil)
	}
	if h.CiphertextLen > MaxCiphertextSize {
		return fail(op, CodeCiphertextLength, nil)
	}
	if h.CiphertextLen != h.PayloadSize+AEADOverhead {
		return fail(op, CodeCiphertextLength, nil)
	}

	return nil
}

func (h Header) marshalBinary() ([]byte, error) {
	if err := h.validate(); err != nil {
		return nil, err
	}

	raw := make([]byte, HeaderSize)
	copy(raw, Magic)
	binary.BigEndian.PutUint16(raw[offsetContainerVersion:], ContainerVersion)
	binary.BigEndian.PutUint16(raw[offsetSchemaVersion:], SchemaVersion)
	binary.BigEndian.PutUint16(raw[offsetFlags:], Flags)
	binary.BigEndian.PutUint16(raw[offsetKEM:], KEMID)
	binary.BigEndian.PutUint16(raw[offsetKDF:], KDFID)
	binary.BigEndian.PutUint16(raw[offsetAEAD:], AEADID)
	copy(raw[offsetConnectorID:], h.ConnectorID[:])
	copy(raw[offsetRecipientKeyID:], h.RecipientKeyID[:])
	copy(raw[offsetSigningKeyID:], h.SigningKeyID[:])
	copy(raw[offsetExportID:], h.ExportID[:])
	binary.BigEndian.PutUint64(raw[offsetCreatedAt:], h.CreatedAt)
	binary.BigEndian.PutUint64(raw[offsetExpiresAt:], h.ExpiresAt)
	binary.BigEndian.PutUint64(raw[offsetPayloadSize:], h.PayloadSize)
	binary.BigEndian.PutUint16(raw[offsetEncLen:], h.EncapsulatedLen)
	binary.BigEndian.PutUint64(raw[offsetCiphertextLen:], h.CiphertextLen)

	return raw, nil
}

func validateTotalLength(actual int, header Header) error {
	variable := header.CiphertextLen + uint64(header.EncapsulatedLen) + SignatureSize
	if variable > uint64(^uint(0)>>1)-HeaderSize {
		return fail("validate envelope", CodeTotalLength, nil)
	}
	want := uint64(HeaderSize) + variable
	if actual < 0 {
		return fail("validate envelope", CodeTotalLength, nil)
	}
	actualLength := uint64(actual) //nolint:gosec // The explicit non-negative check makes this conversion safe.
	if actualLength != want {
		return fail("validate envelope", CodeTotalLength, nil)
	}

	return nil
}

// ParseUUID parses the canonical lowercase hyphenated UUID representation used by v1 payloads.
func ParseUUID(value string) ([16]byte, error) {
	var result [16]byte
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return result, errors.New("invalid canonical UUID")
	}

	compact := value[:8] + value[9:13] + value[14:18] + value[19:23] + value[24:]
	decoded, err := hex.DecodeString(compact)
	if err != nil || hex.EncodeToString(decoded) != compact {
		return result, errors.New("invalid canonical UUID")
	}
	copy(result[:], decoded)
	if allZero(result[:]) {
		return [16]byte{}, errors.New("zero UUID is not allowed")
	}

	return result, nil
}

// FormatUUID formats raw UUID bytes using the canonical lowercase hyphenated representation.
func FormatUUID(value [16]byte) string {
	hexValue := hex.EncodeToString(value[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", hexValue[:8], hexValue[8:12], hexValue[12:16], hexValue[16:20], hexValue[20:])
}

func allZero(value []byte) bool {
	var aggregate byte
	for _, item := range value {
		aggregate |= item
	}

	return aggregate == 0
}
