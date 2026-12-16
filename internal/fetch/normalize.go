// Package fetch owns scheduled bank fetching, normalization into the provider-neutral export
// content, source-content digests, fetch watermarks, and fetch failure classes.
package fetch

import (
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
	"golang.org/x/text/unicode/norm"
)

// errNotBooked marks a row v1 does not import. Pending rows are not data loss: they arrive again,
// booked, on a later fetch. They are counted and shown rather than dropped quietly.
var errNotBooked = errors.New("transaction is not booked")

// errUnusable marks a booked row that cannot be normalized into valid export content. Such rows
// are counted per fetch and surfaced on the dashboard; they are never truncated into shape and
// never silently discarded.
var errUnusable = errors.New("booked transaction cannot be normalized")

// normalize converts one Enable Banking transaction into signed export content.
//
// The mapping mirrors the rules the iOS importer already proved against real banks: a missing
// status means booked, direction comes from the credit/debit indicator, and the date falls back
// from booking to value to transaction date because some connectors send only the last of those.
func normalize(sourceAccountKey, bankName string, transaction eb.Transaction) (envelope.TransactionContent, error) {
	if !isBooked(transaction.Status) {
		return envelope.TransactionContent{}, errNotBooked
	}
	creditDebit, err := direction(transaction.CreditDebitIndicator)
	if err != nil {
		return envelope.TransactionContent{}, err
	}
	bookingDate := firstDate(transaction.BookingDate, transaction.ValueDate, transaction.TransactionDate)
	if bookingDate == "" {
		return envelope.TransactionContent{}, errUnusable
	}
	amount, err := unsignedAmount(transaction.Amount.Amount)
	if err != nil {
		return envelope.TransactionContent{}, err
	}
	lines := remittance(transaction.RemittanceInformation)
	content := envelope.TransactionContent{
		SourceAccountKey:      sourceAccountKey,
		EntryReference:        optionalText(transaction.EntryReference),
		BookingDate:           bookingDate,
		ValueDate:             optionalDate(transaction.ValueDate),
		Amount:                amount,
		Currency:              strings.ToUpper(strings.TrimSpace(transaction.Amount.Currency)),
		CreditDebit:           creditDebit,
		Status:                "booked",
		RemittanceInformation: lines,
		CounterpartyName:      resolveCounterparty(counterparty(creditDebit, transaction), bankName, lines),
	}
	// Text the phone's policy would reject the whole export for is made safe here, before it is
	// stored, digested or compared (review N-1).
	content, _ = envelope.PhoneSafeContent(content)
	if err := content.Validate(); err != nil {
		return envelope.TransactionContent{}, errUnusable
	}

	return content, nil
}

// enableBankingMatchDate is the provider's structured purchase date, kept only when it is a real
// calendar date. It is not part of the exported content: the connector compares it, equal to equal,
// to link a provisional row with the final row that replaced it. Nothing else is read from it.
func enableBankingMatchDate(transaction eb.Transaction) string {
	trimmed := strings.TrimSpace(transaction.TransactionDate)
	if _, err := time.Parse(dateLayout, trimmed); err != nil {
		return ""
	}

	return trimmed
}

// isBooked treats an absent status as booked, matching the iOS import rule: several connectors
// omit the field entirely and return booked entries only.
func isBooked(status string) bool {
	trimmed := strings.TrimSpace(status)

	return trimmed == "" || strings.EqualFold(trimmed, "BOOK")
}

func direction(indicator string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(indicator)) {
	case "CRDT":
		return "credit", nil
	case "DBIT":
		return "debit", nil
	default:
		return "", errUnusable
	}
}

func firstDate(candidates ...string) string {
	for _, candidate := range candidates {
		trimmed := strings.TrimSpace(candidate)
		if isLocalDate(trimmed) {
			return trimmed
		}
	}

	return ""
}

func optionalDate(value string) *string {
	trimmed := strings.TrimSpace(value)
	if !isLocalDate(trimmed) {
		return nil
	}

	return &trimmed
}

// unsignedAmount separates the sign from the magnitude without doing arithmetic: the exported
// amount is the decimal string the bank reported, and direction already comes from the indicator.
func unsignedAmount(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	trimmed = strings.TrimPrefix(trimmed, "+")
	trimmed = strings.TrimPrefix(trimmed, "-")
	if trimmed == "" {
		return "", errUnusable
	}

	return trimmed, nil
}

func remittance(lines []string) []string {
	normalized := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := norm.NFC.String(strings.TrimSpace(line))
		if trimmed == "" {
			continue
		}
		normalized = append(normalized, trimmed)
	}
	if len(normalized) == 0 {
		return nil
	}

	return normalized
}

// counterparty is the other side of the entry: money out names the creditor, money in the debtor.
func counterparty(creditDebit string, transaction eb.Transaction) *string {
	if creditDebit == "credit" {
		return optionalText(transaction.Debtor.Name)
	}

	return optionalText(transaction.Creditor.Name)
}

// Self-referencing counterparty rule, shared by both providers. Some banks set the creditor of a
// card purchase to their own name and carry the merchant only in the remittance, as in
// "PURCHASE 19/09/26 CORNER SHOP 12 TOWN": an optional short non-digit keyword, a
// day-first date, then the merchant text. The pattern is bank-agnostic on purpose, so it needs no
// per-bank table. Store numbers and cities stay; the phone's rules tidy them.
const (
	merchantRemittancePattern = `^\s*(?:[^\d\n]{0,40}?\s)?` +
		`(?:0[1-9]|[12][0-9]|3[01])[/.\-](?:0[1-9]|1[0-2])[/.\-](?:[0-9]{4}|[0-9]{2})` +
		`\s+(.+?)\s*$`
	maxMerchantNameLength = 140
)

var merchantRemittance = regexp.MustCompile(merchantRemittancePattern)

// resolveCounterparty drops a counterparty that is the connection's own bank naming itself and then
// tries to recover the merchant from the remittance. Any other counterparty is returned untouched.
func resolveCounterparty(name *string, bankName string, lines []string) *string {
	if name == nil || !sameBankName(*name, bankName) {
		return name
	}

	return merchantFromRemittance(lines)
}

// sameBankName compares case-insensitively, ignoring punctuation and collapsing whitespace.
func sameBankName(name, bankName string) bool {
	left, right := foldName(name), foldName(bankName)

	return left != "" && left == right
}

func foldName(value string) string {
	var folded strings.Builder
	for _, character := range norm.NFC.String(value) {
		switch {
		case unicode.IsLetter(character) || unicode.IsDigit(character):
			folded.WriteRune(unicode.ToLower(character))
		case unicode.IsSpace(character):
			folded.WriteRune(' ')
		}
	}

	return strings.Join(strings.Fields(folded.String()), " ")
}

func merchantFromRemittance(lines []string) *string {
	match := merchantRemittance.FindStringSubmatch(strings.Join(lines, " "))
	if match == nil {
		return nil
	}
	merchant := strings.Join(strings.Fields(match[1]), " ")
	if merchant == "" || utf8.RuneCountInString(merchant) > maxMerchantNameLength ||
		strings.IndexFunc(merchant, unicode.IsLetter) < 0 {
		return nil
	}

	return &merchant
}

func optionalText(value string) *string {
	trimmed := norm.NFC.String(strings.TrimSpace(value))
	if trimmed == "" {
		return nil
	}

	return &trimmed
}

// isLocalDate is the exported-date rule. A date that is not a real day is no date at all here, as a
// missing one is: the row falls back to its next candidate or, with none left, is unusable.
func isLocalDate(value string) bool { return envelope.ValidLocalDate(value) }
