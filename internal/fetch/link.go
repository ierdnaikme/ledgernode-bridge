package fetch

import (
	"sort"
	"time"
)

// linkWindowDays is how long after a provisional row's booking date its final version may be
// booked and still be recognized: the swap is atomic in the observed feed, but a bank
// that removes the row one fetch before it adds the replacement is covered too.
const linkWindowDays = 10

// linkRow is what the replacement rule reads from one row, in provider-neutral terms. The same view
// serves both sides: a stored row that disappeared from the feed, and a row this fetch would insert
// as new. A row with no match date never takes part.
type linkRow struct {
	// identity orders rows that share a booking date and is how the caller finds the row again.
	identity    string
	bookingDate string
	amount      string // unsigned magnitude, as stored
	creditDebit string
	currency    string
	matchDate   string // the provider's structured purchase date; "" when none
}

// replacementPair names one disappeared row and the new row that replaces it, by identity.
type replacementPair struct {
	disappeared string
	replacement string
}

// linkKey is the group a pair must share: one event has one amount, direction, currency and
// purchase date. The account is fixed by the caller, who passes one account's rows at a time.
type linkKey struct {
	amount      string
	creditDebit string
	currency    string
	matchDate   string
}

// linkReplacements pairs rows that disappeared from the feed with the rows that replaced them.
//
// Disappeared and new rows are grouped by amount, direction, currency and match date, then each
// group links only when both sides hold the same number of rows, paired in (booking date, identity)
// order. A group with unequal counts links nothing: which row replaced which is not knowable, and a
// wrong link would rewrite the wrong transaction on the phone. Equal-count groups pair in order
// because provisional rows carry no merchant, so the owner could not tell them apart either.
// Within a group every pair must also satisfy booking date of the replacement not before the
// disappeared row's and at most linkWindowDays after it; if any pair does not, the whole group
// links nothing for the same reason.
//
// It is pure and deterministic: the result does not depend on the order of its inputs, and pairs
// come back in the order of their disappeared rows.
func linkReplacements(disappeared, fresh []linkRow) []replacementPair {
	gone := groupLinkRows(disappeared)
	added := groupLinkRows(fresh)
	var pairs []replacementPair
	for key, left := range gone {
		right := added[key]
		if len(left) != len(right) || !pairsFitTheWindow(left, right) {
			continue
		}
		for index := range left {
			pairs = append(pairs, replacementPair{disappeared: left[index].identity, replacement: right[index].identity})
		}
	}
	// Map iteration order is random; order the result by the disappeared side.
	order := make(map[string]linkRow, len(disappeared))
	for _, row := range disappeared {
		order[row.identity] = row
	}
	sort.Slice(pairs, func(left, right int) bool {
		a, b := order[pairs[left].disappeared], order[pairs[right].disappeared]
		if a.bookingDate != b.bookingDate {
			return a.bookingDate < b.bookingDate
		}

		return a.identity < b.identity
	})

	return pairs
}

// groupLinkRows drops rows without a match date and returns each group in (booking date,
// identity) order.
func groupLinkRows(rows []linkRow) map[linkKey][]linkRow {
	groups := make(map[linkKey][]linkRow, len(rows))
	for _, row := range rows {
		if row.matchDate == "" {
			continue
		}
		key := linkKey{amount: row.amount, creditDebit: row.creditDebit, currency: row.currency, matchDate: row.matchDate}
		groups[key] = append(groups[key], row)
	}
	for _, group := range groups {
		sort.Slice(group, func(left, right int) bool {
			if group[left].bookingDate != group[right].bookingDate {
				return group[left].bookingDate < group[right].bookingDate
			}

			return group[left].identity < group[right].identity
		})
	}

	return groups
}

// pairsFitTheWindow reports whether every ordered pair has the replacement booked on or after the
// disappeared row and no more than linkWindowDays later. Unparseable dates never fit.
func pairsFitTheWindow(disappeared, replacements []linkRow) bool {
	for index := range disappeared {
		from, err := time.Parse(dateLayout, disappeared[index].bookingDate)
		if err != nil {
			return false
		}
		booked, err := time.Parse(dateLayout, replacements[index].bookingDate)
		if err != nil {
			return false
		}
		if booked.Before(from) || booked.After(from.AddDate(0, 0, linkWindowDays)) {
			return false
		}
	}

	return true
}

// linkRow adapts a stored row to the rule's view.
func (row storedContentRow) linkRow() linkRow {
	return linkRow{
		identity: row.identity, bookingDate: row.bookingDate, amount: row.amount,
		creditDebit: row.creditDebit, currency: row.currency, matchDate: row.matchDate,
	}
}

// linkRow adapts a row of this response to the rule's view.
func (row identifiedTransaction) linkRow() linkRow {
	return linkRow{
		identity: row.kind + ":" + row.id, bookingDate: row.content.BookingDate, amount: row.content.Amount,
		creditDebit: row.content.CreditDebit, currency: row.content.Currency, matchDate: row.matchDate,
	}
}
