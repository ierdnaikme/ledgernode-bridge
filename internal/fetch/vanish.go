package fetch

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"time"
)

// A stored row with a content identity (no usable entry reference) that is missing from a fetch
// response inside the requested window has *disappeared*. Banks that book a card payment
// provisionally and replace it later (provisional-rows plan) make exactly such rows vanish. This
// file only observes and marks that; finding a vanished row's replacement is separate.

// storedContentRow is one stored content-identity row, with what the linking rule later compares.
type storedContentRow struct {
	identity     string
	bookingDate  string
	amount       string
	creditDebit  string
	currency     string
	matchDate    string // "" when the provider supplied none
	digest       string
	vanished     bool
	vanishedAtTS int64
}

// vanishAssessment is the pure outcome of comparing stored rows with one response.
type vanishAssessment struct {
	// disappeared are the rows to mark: in-window, content identity, absent from the response, not
	// already marked. Ordered by (booking date, identity).
	disappeared []storedContentRow
	// inWindow counts every stored in-window content row, marked or not: the guard's denominator.
	inWindow int
	// guardTripped is true when so many rows would disappear without a final version that the
	// response is treated as incomplete. Nothing is then marked or linked for the account in this
	// fetch.
	guardTripped bool
}

const (
	// vanishGuardFloor is the number of simultaneous unexplained disappearances that is always
	// plausible.
	vanishGuardFloor = 3
)

// disappearedRows compares the stored content rows of one account with the content identities this
// response carries, over the inclusive window [from, to]. present holds identities of content-kind
// rows only; reference-identity rows are never compared. The result is not guarded yet. It is pure:
// no clock, no database.
func disappearedRows(stored []storedContentRow, present map[string]struct{}, from, to string) vanishAssessment {
	var assessment vanishAssessment
	for _, row := range stored {
		if row.bookingDate < from || row.bookingDate > to {
			continue
		}
		assessment.inWindow++
		if row.vanished {
			continue
		}
		if _, found := present[row.identity]; found {
			continue
		}
		assessment.disappeared = append(assessment.disappeared, row)
	}
	sortByBookingAndIdentity(assessment.disappeared)

	return assessment
}

// guarded applies the sanity guard. explained holds the identities of rows whose final version the
// response carries: they left because the bank finished them, which is no sign of an incomplete
// response however many there are. Content rows are mostly the ones a bank has yet to finish, so
// after a few days without booking all of them can be replaced at once.
func (a vanishAssessment) guarded(explained map[string]struct{}) vanishAssessment {
	unexplained := 0
	for _, row := range a.disappeared {
		if _, found := explained[row.identity]; !found {
			unexplained++
		}
	}
	a.guardTripped = vanishGuardTrips(unexplained, a.inWindow)
	if a.guardTripped {
		a.disappeared = nil
	}

	return a
}

// identities is the set of newly disappeared rows, by identity.
func (a vanishAssessment) identities() map[string]struct{} {
	identities := make(map[string]struct{}, len(a.disappeared))
	for _, row := range a.disappeared {
		identities[row.identity] = struct{}{}
	}

	return identities
}

// vanishGuardTrips reports whether more than max(3, half) of the account's in-window content rows
// would disappear at once with no final version in sight, which looks like an incomplete response
// rather than a bank rewriting rows.
func vanishGuardTrips(unexplained, inWindow int) bool {
	return unexplained > vanishGuardFloor && unexplained*2 > inWindow
}

func sortByBookingAndIdentity(rows []storedContentRow) {
	sort.Slice(rows, func(left, right int) bool {
		if rows[left].bookingDate != rows[right].bookingDate {
			return rows[left].bookingDate < rows[right].bookingDate
		}

		return rows[left].identity < rows[right].identity
	})
}

// loadContentRows reads the account's content-identity rows that fall inside the window or are
// already marked, so a row that vanished in an earlier fetch stays visible to later steps.
func loadContentRows(
	ctx context.Context,
	transaction *sql.Tx,
	target accountTarget,
	from, to string,
) ([]storedContentRow, error) {
	rows, err := transaction.QueryContext(ctx, `
		SELECT identity, booking_date, amount_text, credit_debit, currency, transaction_date,
		       source_content_digest, vanished_at
		FROM transactions
		WHERE source_account_key = ? AND identity_kind = 'content'
		  AND ((booking_date >= ? AND booking_date <= ?) OR vanished_at IS NOT NULL)
		ORDER BY booking_date, identity
	`, target.key[:], from, to)
	if err != nil {
		return nil, fmt.Errorf("read stored content rows: %w", err)
	}
	defer func() { _ = rows.Close() }()
	stored := make([]storedContentRow, 0, 16)
	for rows.Next() {
		var row storedContentRow
		var matchDate sql.NullString
		var vanishedAt sql.NullInt64
		if err := rows.Scan(
			&row.identity, &row.bookingDate, &row.amount, &row.creditDebit, &row.currency,
			&matchDate, &row.digest, &vanishedAt,
		); err != nil {
			return nil, fmt.Errorf("scan stored content row: %w", err)
		}
		row.matchDate = matchDate.String
		row.vanished = vanishedAt.Valid
		row.vanishedAtTS = vanishedAt.Int64
		stored = append(stored, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate stored content rows: %w", err)
	}

	return stored, nil
}

// contentIdentities is the set of content identities a response carries.
func contentIdentities(incoming []identifiedTransaction) map[string]struct{} {
	present := make(map[string]struct{}, len(incoming))
	for _, row := range incoming {
		if row.kind == "content" {
			present[row.id] = struct{}{}
		}
	}

	return present
}

// markDisappeared writes `vanished_at` for the rows a guarded assessment found newly disappeared.
// It runs inside the account's store transaction before the ordinary upsert, so a crash can never
// leave a mark without the rows the response carried.
func markDisappeared(
	ctx context.Context,
	transaction *sql.Tx,
	target accountTarget,
	assessment vanishAssessment,
	now time.Time,
) error {
	for _, row := range assessment.disappeared {
		if _, err := transaction.ExecContext(ctx, `
			UPDATE transactions SET vanished_at = ?
			WHERE source_account_key = ? AND identity_kind = 'content' AND identity = ?
			  AND vanished_at IS NULL
		`, now.Unix(), target.key[:], row.identity); err != nil {
			return fmt.Errorf("mark disappeared transaction: %w", err)
		}
	}

	return nil
}
