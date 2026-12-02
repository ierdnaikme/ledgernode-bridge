package envelope

import (
	"errors"
	"fmt"
	"math"
	"time"
)

func validatePayloadBinding(payload []byte, header Header) error {
	const op = "validate payload binding"
	decoded, err := ParseExportPayload(payload)
	if err != nil {
		return fail(op, CodePayloadBinding, err)
	}
	// ParseExportPayload already required payload version 1 or 2; the header stays at version 1.
	if decoded.ExportID != FormatUUID(header.ExportID) {
		return fail(op, CodePayloadBinding, errors.New("export ID mismatch"))
	}

	expectedCreatedAt, err := canonicalTimestamp(header.CreatedAt)
	if err != nil {
		return fail(op, CodeTimestamp, err)
	}
	if decoded.CreatedAt != expectedCreatedAt {
		return fail(op, CodePayloadBinding, errors.New("created-at mismatch"))
	}

	return nil
}

func canonicalTimestamp(seconds uint64) (string, error) {
	if seconds > math.MaxInt64 {
		return "", errors.New("timestamp exceeds signed range")
	}
	value := time.Unix(int64(seconds), 0).UTC()
	if value.Year() < 0 || value.Year() > 9999 {
		return "", fmt.Errorf("timestamp year %d is outside RFC 3339", value.Year())
	}

	return value.Format(time.RFC3339), nil
}
