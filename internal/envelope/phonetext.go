package envelope

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
	"golang.org/x/text/unicode/rangetable"
)

// The phone applies its `financial-plain-text-v1` policy (ledgernode `ConnectorContentSanitizer`,
// `FinancialPlainTextPolicy`) to every text field of an export, and rejects the whole export, not
// the row, in three cases this connector used to admit (review N-1):
//
//  1. a scalar unassigned in the phone's pinned Unicode 17.0.0 tables, in any text field;
//  2. an entry reference that holds any scalar the policy removes: a control, a bidi control, a
//     join control, a variation selector, a tag, or another default-ignorable scalar; and
//  3. text that is NFC under this connector's tables but not under the phone's.
//
// Text is therefore made phone-safe before it is stored, and again before it is exported, so rows
// stored before this rule still reach the phone. A display field keeps its text and has each
// scalar the connector cannot vouch for replaced by U+FFFD. An entry reference is identity
// evidence and is never rewritten: one that fails is dropped, and the row falls back to a content
// identity, as an ambiguous reference already does.
//
// "Cannot vouch for" means unassigned in the Unicode version of the NFC tables this binary links,
// capped at the phone's version. Unicode's normalization stability policy then settles case 3:
// NFC of text made only of scalars assigned in that version does not change in any later version,
// so text NFC-normalized here is NFC for the phone too.
//
// Under Go 1.27 `golang.org/x/text` selects its Unicode 17.0.0 tables, the phone's version, so
// nothing the phone accepts is replaced. Under Go 1.26 it selected 15.0.0, which turned every
// character assigned in Unicode 16 or 17 into U+FFFD; `go.mod`'s floor keeps the build off that,
// and TestPhoneSafeTextFollowsThePhonesPolicy fails if the two versions ever differ again.

// PhoneUnicodeVersion is the Unicode version of the phone's pinned text tables.
const PhoneUnicodeVersion = "17.0.0"

// textPolicyVersion is the Unicode version whose assigned scalars this connector passes through.
var textPolicyVersion = olderVersion(norm.Version, PhoneUnicodeVersion)

var policyAssigned = rangetable.Assigned(textPolicyVersion)

// PhoneSafeText returns value with every scalar the phone could reject replaced by U+FFFD, in NFC.
// It is never longer than value.
func PhoneSafeText(value string) string {
	if !strings.ContainsFunc(value, notVouchedFor) {
		return norm.NFC.String(value)
	}
	var builder strings.Builder
	builder.Grow(len(value))
	for _, character := range value {
		if notVouchedFor(character) {
			character = utf8.RuneError
		}
		builder.WriteRune(character)
	}

	return norm.NFC.String(builder.String())
}

// PhoneSafeReference reports whether an entry reference reaches the phone unchanged: every scalar
// is assigned and none is one the phone's policy would remove.
func PhoneSafeReference(value string) bool {
	return !strings.ContainsFunc(value, func(character rune) bool {
		return notVouchedFor(character) || phoneRemoves(character)
	}) && norm.NFC.IsNormalString(value)
}

// PhoneVisible reports whether text keeps at least one scalar after the phone removes what its
// policy removes. A required field, the account name, must.
func PhoneVisible(value string) bool {
	return strings.ContainsFunc(value, func(character rune) bool {
		return !notVouchedFor(character) && !phoneRemoves(character) && !unicode.IsSpace(character)
	})
}

// PhoneSafeContent applies PhoneSafeText to every display field and drops an entry reference that
// PhoneSafeReference refuses. It reports whether anything changed.
func PhoneSafeContent(content TransactionContent) (TransactionContent, bool) {
	changed := false
	if content.EntryReference != nil && !PhoneSafeReference(*content.EntryReference) {
		content.EntryReference = nil
		changed = true
	}
	if content.CounterpartyName != nil {
		if safe := PhoneSafeText(*content.CounterpartyName); safe != *content.CounterpartyName {
			content.CounterpartyName = &safe
			changed = true
		}
	}
	copied := false
	for index, line := range content.RemittanceInformation {
		if safe := PhoneSafeText(line); safe != line {
			if !copied {
				// Copy before the first write: the slice may be shared with the caller's row.
				content.RemittanceInformation = append([]string(nil), content.RemittanceInformation...)
				copied = true
			}
			content.RemittanceInformation[index] = safe
			changed = true
		}
	}

	return content, changed
}

func notVouchedFor(character rune) bool {
	return !unicode.Is(policyAssigned, character)
}

// phoneRemoves is a superset of the phone's removed classes: C0 and C1 controls, bidi and join
// controls, variation selectors, tags, the interlinear annotation characters, and the
// default-ignorable scalars. Cf as a whole stands in for the part of Default_Ignorable_Code_Point
// it contributes, so a few format characters the phone keeps are refused here too; for an entry
// reference that only means a content identity instead of a reference.
func phoneRemoves(character rune) bool {
	switch {
	case character <= 0x1F, character >= 0x7F && character <= 0x9F:
		return true
	case character >= 0xE0000 && character <= 0xE0FFF:
		return true
	}

	return unicode.In(character,
		unicode.Cf, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point,
		unicode.Join_Control, unicode.Bidi_Control)
}

// olderVersion returns whichever of two dotted Unicode versions is older.
func olderVersion(left, right string) string {
	leftParts, rightParts := strings.Split(left, "."), strings.Split(right, ".")
	for index := range max(len(leftParts), len(rightParts)) {
		leftValue, rightValue := versionPart(leftParts, index), versionPart(rightParts, index)
		if leftValue != rightValue {
			if leftValue < rightValue {
				return left
			}

			return right
		}
	}

	return left
}

func versionPart(parts []string, index int) int {
	if index >= len(parts) {
		return 0
	}
	value, err := strconv.Atoi(parts[index])
	if err != nil {
		return 0
	}

	return value
}
