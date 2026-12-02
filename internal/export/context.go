package export

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
)

// Referenced reports whether the row has a bank reference. An empty reference, or one of white
// space only, counts as none, as it does on the phone (spec/outbox.md, section 2).
func Referenced(row Row) bool {
	reference := row.Transaction.Content.EntryReference
	return reference != nil && strings.TrimSpace(*reference) != ""
}

// ContextKey is the key under which rows without a bank reference are context for one another: the
// account, the direction, the booking date, the currency and the amount's numeric value, so that
// "10.5" and "10.50" are equal. It leaves value_date and every text out on purpose.
func ContextKey(row Row) string {
	c := row.Transaction.Content
	return strings.Join([]string{c.SourceAccountKey, c.CreditDebit, c.BookingDate, c.Currency, numeric(c.Amount)}, "|")
}

// numeric writes an unsigned decimal in one form: no leading zeros before the point, no trailing
// zeros after it, and no point when nothing follows it.
func numeric(amount string) string {
	whole, fraction, _ := strings.Cut(amount, ".")
	whole = strings.TrimLeft(whole, "0")
	if whole == "" {
		whole = "0"
	}
	fraction = strings.TrimRight(fraction, "0")
	if fraction == "" {
		return whole
	}
	return whole + "." + fraction
}

// Context returns the rows the row needs as context: every row before it in change order, without
// a bank reference, with its context key, and not left out. A row with a bank reference needs
// none. It reads at most limit+1 of them, so more than limit means the row's context is over the
// cap.
func Context(ctx context.Context, q Querier, row Row, limit int) ([]Row, error) {
	if Referenced(row) {
		return nil, nil
	}
	c := row.Transaction.Content
	key, err := accountKey(c.SourceAccountKey)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT `+rowColumns+` FROM transactions t
        WHERE t.source_account_key = ? AND t.booking_date = ? AND t.credit_debit = ? AND t.currency = ?
          AND `+amountForm+` = ? AND t.change_revision > 0 AND t.change_revision < ? AND `+notLeftOut+`
        ORDER BY t.change_revision`, key, c.BookingDate, c.CreditDebit, c.Currency, sqlAmountForm(c.Amount), row.Revision)
	if err != nil {
		return nil, fmt.Errorf("export: select context rows: %w", err)
	}
	defer func() { _ = rows.Close() }()
	want := ContextKey(row)
	var out []Row
	for rows.Next() && len(out) <= limit {
		candidate, ok, err := scanRow(rows)
		if err != nil {
			return nil, err
		}
		if ok && !Referenced(candidate) && ContextKey(candidate) == want {
			out = append(out, candidate)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("export: read context rows: %w", err)
	}
	return out, nil
}

// amountForm is the amount in one form, written as the context index writes it so that the query
// uses the index. It is sqlAmountForm in SQL.
const amountForm = `ltrim(CASE WHEN instr(t.amount_text, '.') > 0 THEN rtrim(rtrim(t.amount_text, '0'), '.') ELSE t.amount_text END, '0')`

// sqlAmountForm is amountForm in Go.
func sqlAmountForm(amount string) string {
	if strings.Contains(amount, ".") {
		amount = strings.TrimRight(strings.TrimRight(amount, "0"), ".")
	}
	return strings.TrimLeft(amount, "0")
}

func accountKey(formatted string) ([]byte, error) {
	b, err := hex.DecodeString(strings.ReplaceAll(formatted, "-", ""))
	if err != nil || len(b) != 16 {
		return nil, fmt.Errorf("export: a row's account key is not a UUID")
	}
	return b, nil
}
