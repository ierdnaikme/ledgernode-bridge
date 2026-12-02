// Package export reads the stored rows a batch carries and builds a batch's payload
// (spec/envelope.md, spec/export-schema.json). It decides nothing about which rows go in which batch:
// the outbox package cuts the batches.
package export

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
)

// Querier is what the readers need: a *sql.DB, a *sql.Conn or a *sql.Tx.
type Querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Row is one stored transaction as a batch carries it.
type Row struct {
	Transaction envelope.ExportTransaction
	// Revision is the row's change revision.
	Revision int64
	// Stored is the digest stored with the row. It differs from the exported one when the row's
	// text was made phone-safe at export; what is left out is named by the stored one.
	Stored string
}

// Scan is what one read found.
type Scan struct {
	// Rows are the rows that may be exported, in the order read.
	Rows []Row
	// Through is the highest change revision read, rows withheld included; zero when none was read.
	Through int64
	// More reports that the read stopped at its limit with rows left to read.
	More bool
	// Withheld counts rows read but not exportable: a date the phone would refuse.
	Withheld int
}

const rowColumns = `t.source_account_key, t.entry_reference, t.booking_date, t.value_date, t.amount_text,
    t.currency, t.credit_debit, t.status, t.remittance_json, t.counterparty_name, t.source_content_digest,
    t.change_revision, t.supersedes_digest`

// notLeftOut keeps out the rows and accounts a reject left out (spec/outbox.md, section 7).
const notLeftOut = `NOT EXISTS (SELECT 1 FROM left_out_accounts a WHERE a.source_account_key = t.source_account_key)
    AND NOT EXISTS (SELECT 1 FROM left_out_rows r WHERE lower(hex(r.source_content_digest)) = t.source_content_digest)`

// Fresh reads the rows changed after the revision after and at most through, in change order, and
// stops once it holds limit+1 exportable rows; More then reports that rows are left.
func Fresh(ctx context.Context, q Querier, after, through int64, limit int) (Scan, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+rowColumns+` FROM transactions t
        WHERE t.change_revision > ? AND t.change_revision <= ? AND `+notLeftOut+`
        ORDER BY t.change_revision`, after, through)
	if err != nil {
		return Scan{}, fmt.Errorf("export: select new rows: %w", err)
	}
	return collect(rows, limit)
}

// Overlap reads at most limit rows the phone already has, those at or before the watermark that
// changed at or after since, the most recently changed first, and returns them in change order.
func Overlap(ctx context.Context, q Querier, watermark int64, since time.Time, limit int) ([]Row, error) {
	if limit <= 0 || watermark <= 0 {
		return nil, nil
	}
	rows, err := q.QueryContext(ctx, `SELECT `+rowColumns+` FROM transactions t
        WHERE t.change_revision > 0 AND t.change_revision <= ? AND t.last_changed_at >= ? AND `+notLeftOut+`
        ORDER BY t.change_revision DESC`, watermark, since.Unix())
	if err != nil {
		return nil, fmt.Errorf("export: select overlap rows: %w", err)
	}
	scan, err := collect(rows, limit)
	if err != nil {
		return nil, err
	}
	chosen := scan.Rows
	if len(chosen) > limit {
		chosen = chosen[:limit]
	}
	for left, right := 0, len(chosen)-1; left < right; left, right = left+1, right-1 {
		chosen[left], chosen[right] = chosen[right], chosen[left]
	}
	return chosen, nil
}

// collect reads rows until it holds limit+1 exportable ones, and closes them.
func collect(rows *sql.Rows, limit int) (Scan, error) {
	defer func() { _ = rows.Close() }()
	var scan Scan
	for rows.Next() {
		if len(scan.Rows) > limit {
			scan.More = true
			break
		}
		row, ok, err := scanRow(rows)
		if err != nil {
			return Scan{}, err
		}
		if row.Revision > scan.Through {
			scan.Through = row.Revision
		}
		if !ok {
			scan.Withheld++
			continue
		}
		scan.Rows = append(scan.Rows, row)
	}
	if err := rows.Err(); err != nil {
		return Scan{}, fmt.Errorf("export: read rows: %w", err)
	}
	return scan, nil
}

// scanRow reads one stored row. A row whose dates the phone would refuse is withheld (ok false):
// one such row makes the phone reject the whole file. The digest is computed again, because it must
// equal the one the phone computes from the bytes it receives; a row stored before its text was
// made phone-safe is made safe now and carries the digest of what the phone receives.
func scanRow(rows *sql.Rows) (Row, bool, error) {
	var content envelope.TransactionContent
	var reference, valueDate, counterparty, supersedes sql.NullString
	var remittance, digest string
	var revision int64
	var key []byte
	if err := rows.Scan(&key, &reference, &content.BookingDate, &valueDate, &content.Amount, &content.Currency,
		&content.CreditDebit, &content.Status, &remittance, &counterparty, &digest, &revision, &supersedes); err != nil {
		return Row{}, false, fmt.Errorf("export: scan a row: %w", err)
	}
	if len(key) != 16 {
		return Row{}, false, errors.New("export: a stored row has an invalid account key")
	}
	content.SourceAccountKey = envelope.FormatUUID([16]byte(key))
	if reference.Valid {
		content.EntryReference = &reference.String
	}
	if valueDate.Valid {
		content.ValueDate = &valueDate.String
	}
	if counterparty.Valid {
		content.CounterpartyName = &counterparty.String
	}
	if err := json.Unmarshal([]byte(remittance), &content.RemittanceInformation); err != nil {
		return Row{}, false, fmt.Errorf("export: decode a stored remittance: %w", err)
	}
	row := Row{Revision: revision, Stored: digest}
	if !envelope.ValidLocalDate(content.BookingDate) ||
		(content.ValueDate != nil && !envelope.ValidLocalDate(*content.ValueDate)) {
		return row, false, nil
	}
	recomputed, err := content.Digest()
	if err != nil {
		return Row{}, false, err
	}
	if recomputed != digest {
		return Row{}, false, errors.New("export: a stored digest does not match its row")
	}
	if safe, changed := envelope.PhoneSafeContent(content); changed {
		if digest, err = safe.Digest(); err != nil {
			return Row{}, false, err
		}
		content = safe
	}
	row.Transaction = envelope.ExportTransaction{Content: content, Digest: digest, SupersedesDigest: supersedes.String}
	return row, true, nil
}

// StoredDigests returns the stored digests of the rows the phone knows by the digest given: the
// digest of the content it received, which differs from the stored one when the text was made
// phone-safe at export. It reads every row, so it is for rejects, which are rare.
func StoredDigests(ctx context.Context, q Querier, exported string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+rowColumns+` FROM transactions t WHERE t.change_revision > 0`)
	if err != nil {
		return nil, fmt.Errorf("export: select rows: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		row, ok, err := scanRow(rows)
		if err != nil {
			return nil, err
		}
		if ok && row.Transaction.Digest == exported && !slices.Contains(out, row.Stored) {
			out = append(out, row.Stored)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("export: read rows: %w", err)
	}
	return out, nil
}

// IncludeBalances reports whether the admin turned balances on; it decides the payload version.
func IncludeBalances(ctx context.Context, q Querier) (bool, error) {
	var value string
	err := q.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, state.IncludeBalancesKey).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("export: read the balances setting: %w", err)
	}
	return value == "1", nil
}

// Accounts reads every stored account with the name, mask and, when balances are on, the booked
// balance a batch carries, keyed by source_account_key. A batch lists only the accounts its rows
// reference.
func Accounts(ctx context.Context, q Querier, includeBalances bool) (map[string]envelope.ExportAccount, error) {
	rows, err := q.QueryContext(ctx, `SELECT source_account_key, name, currency, iban_masked FROM bank_accounts`)
	if err != nil {
		return nil, fmt.Errorf("export: select accounts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	accounts := map[string]envelope.ExportAccount{}
	for rows.Next() {
		var key []byte
		var account envelope.ExportAccount
		if err := rows.Scan(&key, &account.Name, &account.Currency, &account.IBANMasked); err != nil {
			return nil, fmt.Errorf("export: scan an account: %w", err)
		}
		if len(key) != 16 {
			return nil, errors.New("export: a stored account key is invalid")
		}
		account.SourceAccountKey = envelope.FormatUUID([16]byte(key))
		account.Name = accountName(account)
		account.IBANMasked = envelope.PhoneSafeText(account.IBANMasked)
		accounts[account.SourceAccountKey] = account
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("export: read accounts: %w", err)
	}
	if includeBalances {
		if err := attachBalances(ctx, q, accounts); err != nil {
			return nil, err
		}
	}
	return accounts, nil
}

// attachBalances adds each account's stored booked balance. A balance never makes a batch; it rides
// along with rows. One the phone would refuse is left out, since the phone refuses the whole file
// for it.
func attachBalances(ctx context.Context, q Querier, accounts map[string]envelope.ExportAccount) error {
	rows, err := q.QueryContext(ctx, `SELECT source_account_key, amount_text, credit_debit, currency, reference_date
        FROM account_balances`)
	if err != nil {
		return fmt.Errorf("export: select balances: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var key []byte
		var balance envelope.ExportBalance
		if err := rows.Scan(&key, &balance.Amount, &balance.CreditDebit, &balance.Currency, &balance.ReferenceDate); err != nil {
			return fmt.Errorf("export: scan a balance: %w", err)
		}
		if len(key) != 16 {
			return errors.New("export: a stored balance has an invalid account key")
		}
		balance.Kind = envelope.BalanceKindBooked
		name := envelope.FormatUUID([16]byte(key))
		account, ok := accounts[name]
		if !ok || balance.Currency != account.Currency || balance.Validate() != nil {
			continue
		}
		account.Balance = &balance
		accounts[name] = account
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("export: read balances: %w", err)
	}
	return nil
}

// accountName is a name the phone accepts: once its text policy removes what it removes, at least
// one character must be left, or it rejects the whole file. An empty stored name falls back to the
// mask, then to the currency. The name is display text only, never identity.
func accountName(account envelope.ExportAccount) string {
	if name := envelope.PhoneSafeText(strings.TrimSpace(account.Name)); envelope.PhoneVisible(name) {
		return name
	}
	if masked := envelope.PhoneSafeText(strings.TrimSpace(account.IBANMasked)); envelope.PhoneVisible(masked) {
		return masked
	}
	if currency := strings.TrimSpace(account.Currency); currency != "" {
		return currency + " account"
	}
	return "Account"
}
