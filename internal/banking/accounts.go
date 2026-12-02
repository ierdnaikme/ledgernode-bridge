package banking

import (
	"strings"
	"unicode"
)

// Account is the provider-neutral view of one bank account, ready for reconciliation and
// persistence. Aliases are the deduplicated identification hashes retained for renewal matching;
// PrimaryAlias is the one stored on the account row.
type Account struct {
	UID              string
	Name             string
	Currency         string
	MaskedIdentifier string
	PrimaryAlias     string
	Aliases          []string
}

const (
	minimumMaskableLength    = 8
	visibleTrailingCharacter = 4
)

// MaskIdentifier hides all but the last four characters of an account identifier for the export
// payload's display-only field. An IBAN keeps its country prefix; anything that does not look like
// an account number is returned unchanged.
func MaskIdentifier(value string) string {
	trimmed := strings.TrimSpace(value)
	compact := strings.ReplaceAll(trimmed, " ", "")
	runes := []rune(compact)
	if len(runes) < minimumMaskableLength {
		return trimmed
	}
	tail := string(runes[len(runes)-visibleTrailingCharacter:])
	if ibanShaped(runes) {
		return strings.ToUpper(string(runes[:2])) + " •••• " + tail
	}
	for _, character := range runes {
		if !unicode.IsDigit(character) {
			return trimmed
		}
	}

	return "•••• " + tail
}

// ibanShaped checks the ISO 13616 shape only. A malformed IBAN must still be masked rather than
// printed in full, so this deliberately performs no checksum validation.
func ibanShaped(runes []rune) bool {
	if len(runes) < 15 || len(runes) > 34 {
		return false
	}
	if !unicode.IsLetter(runes[0]) || !unicode.IsLetter(runes[1]) ||
		!unicode.IsDigit(runes[2]) || !unicode.IsDigit(runes[3]) {
		return false
	}
	for _, character := range runes {
		if !unicode.IsLetter(character) && !unicode.IsDigit(character) {
			return false
		}
	}

	return true
}

// DisplayName guarantees a non-empty display name. A provider that supplies none is ordinary
// under PSD2, and the importer rejects an entire export when a mapped account's name is empty, so
// the connector names the account rather than shipping a bundle that can never be imported.
//
// The name is display text only: the importer maps on source_account_key, so a synthesized name
// cannot affect reconciliation, watermarks, or identity.
func DisplayName(name, maskedIdentifier, currency string) string {
	if trimmed := strings.TrimSpace(name); trimmed != "" {
		return trimmed
	}
	if maskedIdentifier != "" {
		return maskedIdentifier
	}
	if trimmedCurrency := strings.TrimSpace(currency); trimmedCurrency != "" {
		return trimmedCurrency + " account"
	}

	return "Account"
}
