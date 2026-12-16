// Package securitylog defines the deliberately narrow logging boundary for security events.
package securitylog

import (
	"crypto/sha256"
	"encoding/hex"
)

type Logger interface {
	Printf(format string, values ...any)
}

type discard struct{}

func (discard) Printf(string, ...any) {}

func OrDiscard(logger Logger) Logger {
	if logger == nil {
		return discard{}
	}
	return logger
}

// Identifier returns a short one-way value for correlating events without retaining the input.
func Identifier(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:8])
}
