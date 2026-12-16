package fetch

import (
	"strings"

	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gocardless"
)

// bankVersion is what the superseded-version rule reads from one provider row, in provider-neutral
// terms. A row with no reference never takes part.
type bankVersion struct {
	reference     string
	transactionID string // empty when the provider supplies none
	// requireTransactionID makes a shared, non-empty transaction ID part of the event: rows without
	// one on both sides are never the same event.
	requireTransactionID bool
	amount               string // unsigned magnitude
	creditDebit          string
	currency             string
	valueDate            string
	creditor             string // counterparty account identifiers, normalized
	debtor               string
	bookingDate          string // the effective booking date normalization would use
	counterparty         string // the name normalization would export
	remittance           string
}

// collapseSupersededVersions reduces rows that share an entry reference and describe one financial
// event to the latest version. Some banks (BGL BNP Paribas) first book a card payment provisionally
// and days later rewrite it with a later entry date and the merchant, yet the feed keeps both. The
// event is the same amount, sign, currency, value date and counterparty accounts, and the same
// transaction ID: when both rows carry one for Enable Banking, always for GoCardless, whose
// entry references are reused across unrelated rows. Remittance is not compared: the bank may
// rewrite it.
// Rows that share a reference but not an event are left alone for the collision rules. It returns
// the surviving rows in their original order and how many versions were dropped.
func collapseSupersededVersions[T any](rows []T, view func(T) bankVersion) ([]T, int) {
	kept, dropped, _ := collapseVersions(rows, view)

	return kept, dropped
}

// collapseVersions is collapseSupersededVersions that also returns, per entry reference, the
// versions it dropped. Each was proven to be an earlier version of the row kept under that
// reference by the same rule, which for GoCardless includes the same transaction ID. A stored row
// that equals one of them is therefore that event's earlier version too (review F-20).
func collapseVersions[T any](rows []T, view func(T) bankVersion) ([]T, int, map[string][]bankVersion) {
	versions := make([]bankVersion, len(rows))
	byReference := make(map[string][]int, len(rows))
	for index, row := range rows {
		versions[index] = view(row)
		if reference := versions[index].reference; reference != "" {
			byReference[reference] = append(byReference[reference], index)
		}
	}
	dropped := make(map[int]struct{})
	for _, indexes := range byReference {
		if len(indexes) < 2 {
			continue
		}
		// Each cluster holds rows of one event; the first member is its comparison anchor.
		var clusters [][]int
		for _, index := range indexes {
			placed := false
			for position, cluster := range clusters {
				if sameEvent(versions[cluster[0]], versions[index]) {
					clusters[position] = append(cluster, index)
					placed = true
					break
				}
			}
			if !placed {
				clusters = append(clusters, []int{index})
			}
		}
		for _, cluster := range clusters {
			chosen := cluster[0]
			for _, index := range cluster[1:] {
				if laterVersion(versions[index], versions[chosen]) {
					chosen = index
				}
			}
			for _, index := range cluster {
				if index != chosen {
					dropped[index] = struct{}{}
				}
			}
		}
	}
	if len(dropped) == 0 {
		return rows, 0, nil
	}
	kept := make([]T, 0, len(rows)-len(dropped))
	earlier := make(map[string][]bankVersion, len(dropped))
	for index, row := range rows {
		if _, skip := dropped[index]; !skip {
			kept = append(kept, row)

			continue
		}
		earlier[versions[index].reference] = append(earlier[versions[index].reference], versions[index])
	}

	return kept, len(dropped), earlier
}

func sameEvent(a, b bankVersion) bool {
	if a.requireTransactionID || b.requireTransactionID {
		// A reused entry reference carries no proof of one event, so without the same transaction ID
		// on both rows two identical purchases would be merged and one silently lost.
		if a.transactionID == "" || a.transactionID != b.transactionID {
			return false
		}
	} else if a.transactionID != "" && b.transactionID != "" && a.transactionID != b.transactionID {
		return false
	}

	return a.amount == b.amount && a.creditDebit == b.creditDebit && a.currency == b.currency &&
		a.valueDate == b.valueDate && a.creditor == b.creditor && a.debtor == b.debtor
}

// laterVersion orders two versions of one event: the later booking date wins, then a counterparty
// name, then the lexicographically greater name and remittance so the choice never depends on the
// order the bank listed the rows in.
func laterVersion(candidate, current bankVersion) bool {
	if candidate.bookingDate != current.bookingDate {
		return candidate.bookingDate > current.bookingDate
	}
	if (candidate.counterparty == "") != (current.counterparty == "") {
		return candidate.counterparty != ""
	}
	if candidate.counterparty != current.counterparty {
		return candidate.counterparty > current.counterparty
	}

	return candidate.remittance > current.remittance
}

func accountIdentifier(parts ...string) string {
	normalized := make([]string, len(parts))
	for index, part := range parts {
		normalized[index] = strings.ToUpper(strings.Join(strings.Fields(part), ""))
	}

	return strings.Join(normalized, "|")
}

func unsignedMagnitude(amount string) (magnitude string, negative bool) {
	trimmed := strings.TrimSpace(amount)
	if strings.HasPrefix(trimmed, "-") {
		return strings.TrimPrefix(trimmed, "-"), true
	}

	return strings.TrimPrefix(trimmed, "+"), false
}

func optionalValue(value *string) string {
	if value == nil {
		return ""
	}

	return *value
}

// enableBankingVersion maps an Enable Banking row. Amounts are unsigned and the sign is the credit
// or debit indicator. Pending rows never take part, so they cannot supersede or be superseded.
func enableBankingVersion(transaction eb.Transaction) bankVersion {
	if !isBooked(transaction.Status) {
		return bankVersion{}
	}
	creditDebit := strings.ToUpper(strings.TrimSpace(transaction.CreditDebitIndicator))
	if mapped, err := direction(creditDebit); err == nil {
		creditDebit = mapped
	}
	magnitude, _ := unsignedMagnitude(transaction.Amount.Amount)
	account := func(value eb.TransactionAccount) string {
		return accountIdentifier(value.IBAN, value.Other.Identification)
	}

	return bankVersion{
		reference:     strings.TrimSpace(transaction.EntryReference),
		transactionID: strings.TrimSpace(transaction.TransactionID),
		amount:        magnitude,
		creditDebit:   creditDebit,
		currency:      strings.ToUpper(strings.TrimSpace(transaction.Amount.Currency)),
		valueDate:     strings.TrimSpace(transaction.ValueDate),
		creditor:      account(transaction.CreditorAccount),
		debtor:        account(transaction.DebtorAccount),
		bookingDate:   firstDate(transaction.BookingDate, transaction.ValueDate, transaction.TransactionDate),
		counterparty:  optionalValue(counterparty(creditDebit, transaction)),
		remittance:    strings.Join(remittance(transaction.RemittanceInformation), "\n"),
	}
}

// goCardlessVersion maps a booked GoCardless row. The sign is the leading minus of the amount. In
// the sandbox, distinct transactions share one entry reference, while a real bank's duplicate
// versions carry identical transaction IDs, so a matching ID is required.
func goCardlessVersion(transaction gocardless.Transaction) bankVersion {
	magnitude, negative := unsignedMagnitude(string(transaction.TransactionAmount.Amount))
	creditDebit := "credit"
	if negative {
		creditDebit = "debit"
	}
	account := func(value gocardless.Account) string { return accountIdentifier(value.IBAN, value.BBAN) }

	return bankVersion{
		reference:            strings.TrimSpace(transaction.EntryReference),
		transactionID:        strings.TrimSpace(transaction.TransactionID),
		requireTransactionID: true,
		amount:               magnitude,
		creditDebit:          creditDebit,
		currency:             strings.ToUpper(strings.TrimSpace(transaction.TransactionAmount.Currency)),
		valueDate:            strings.TrimSpace(transaction.ValueDate),
		creditor:             account(transaction.CreditorAccount),
		debtor:               account(transaction.DebtorAccount),
		bookingDate: firstGoCardlessDate(
			transaction.BookingDate, transaction.ValueDate,
			datePart(transaction.BookingDateTime), datePart(transaction.ValueDateTime),
		),
		counterparty: optionalValue(goCardlessCounterparty(creditDebit, transaction)),
		remittance:   strings.Join(goCardlessRemittance(transaction), "\n"),
	}
}
