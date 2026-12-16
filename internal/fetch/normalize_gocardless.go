package fetch

import (
	"slices"
	"strings"

	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gocardless"
)

// normalizeGoCardless converts one booked GoCardless transaction into signed export content. The
// mapping is frozen at the first real export: changing it re-digests every stored row and floods
// the phone with "changed at source". Pending rows never reach it; the caller counts them.
//
// transactionId and internalTransactionId are fetching metadata, never identity and never content,
// so the entry reference comes from entryReference alone. additionalInformation is not remittance.
func normalizeGoCardless(sourceAccountKey, bankName string, transaction gocardless.Transaction) (envelope.TransactionContent, error) {
	amountText := strings.TrimSpace(string(transaction.TransactionAmount.Amount))
	creditDebit := "credit"
	if strings.HasPrefix(amountText, "-") {
		creditDebit = "debit"
	}
	bookingDate := firstGoCardlessDate(
		transaction.BookingDate,
		transaction.ValueDate,
		datePart(transaction.BookingDateTime),
		datePart(transaction.ValueDateTime),
	)
	if bookingDate == "" {
		return envelope.TransactionContent{}, errUnusable
	}
	// Exactly one sign is removed; the envelope's unsigned-decimal rule rejects anything left over.
	amount := amountText
	if strings.HasPrefix(amount, "-") || strings.HasPrefix(amount, "+") {
		amount = amount[1:]
	}
	if amount == "" {
		return envelope.TransactionContent{}, errUnusable
	}
	lines := goCardlessRemittance(transaction)
	content := envelope.TransactionContent{
		SourceAccountKey:      sourceAccountKey,
		EntryReference:        optionalText(transaction.EntryReference),
		BookingDate:           bookingDate,
		ValueDate:             optionalDate(transaction.ValueDate),
		Amount:                amount,
		Currency:              strings.ToUpper(strings.TrimSpace(transaction.TransactionAmount.Currency)),
		CreditDebit:           creditDebit,
		Status:                "booked",
		RemittanceInformation: lines,
		CounterpartyName:      resolveCounterparty(goCardlessCounterparty(creditDebit, transaction), bankName, lines),
	}
	// Text the phone's policy would reject the whole export for is made safe here, before it is
	// stored, digested or compared (review N-1).
	content, _ = envelope.PhoneSafeContent(content)
	if err := content.Validate(); err != nil {
		return envelope.TransactionContent{}, errUnusable
	}

	return content, nil
}

func firstGoCardlessDate(candidates ...string) string {
	for _, candidate := range candidates {
		if trimmed := strings.TrimSpace(candidate); isLocalDate(trimmed) {
			return trimmed
		}
	}

	return ""
}

// datePart is the first ten characters of a date-time, used only when they are a date and the
// string ends there or continues with `T` or a space. Anything else yields no candidate.
func datePart(value string) string {
	trimmed := strings.TrimSpace(value)
	if len(trimmed) < 10 || !isLocalDate(trimmed[:10]) {
		return ""
	}
	if len(trimmed) > 10 && trimmed[10] != 'T' && trimmed[10] != ' ' {
		return ""
	}

	return trimmed[:10]
}

// goCardlessRemittance joins the unstructured lines (the array, else the single string) with the
// structured reference when it is not already one of them.
func goCardlessRemittance(transaction gocardless.Transaction) []string {
	lines := remittance(transaction.RemittanceInformationUnstructuredArray)
	if len(lines) == 0 {
		lines = remittance([]string{transaction.RemittanceInformationUnstructured})
	}
	if structured := remittance([]string{transaction.RemittanceInformationStructured}); len(structured) == 1 &&
		!slices.Contains(lines, structured[0]) {
		lines = append(lines, structured[0])
	}

	return lines
}

// goCardlessCounterparty is the other side of the entry: money in names the debtor, money out the
// creditor. There is no ultimate-party fallback.
func goCardlessCounterparty(creditDebit string, transaction gocardless.Transaction) *string {
	if creditDebit == "credit" {
		return optionalText(transaction.DebtorName)
	}

	return optionalText(transaction.CreditorName)
}
