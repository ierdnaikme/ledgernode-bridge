package fetch

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
)

const dateLayout = "2006-01-02"

type accountTarget struct {
	connection [16]byte
	key        [16]byte
	keyText    string
	uid        string
	watermark  string
	provider   string
	currency   string
	// bankName is the connection's aspsp_name, used to spot a bank naming itself as counterparty.
	bankName string
	// maxHistoricalDays is the history the authorization granted; nil when the provider never said.
	maxHistoricalDays *int
}

type upsertCounts struct {
	inserted  int
	changed   int
	unchanged int
	ambiguous int
	// vanished counts rows newly marked as having left the feed; vanishGuardTrips is 1 when the
	// response looked incomplete and nothing was marked.
	vanished         int
	vanishGuardTrips int
	// replaced counts provisional rows that became their final version in place.
	replaced int
}

// accountRows is one account's normalized response, with the window it was enforced over.
type accountRows struct {
	contents   []envelope.TransactionContent
	matchDates []string
	from, to   string
	// earlierVersions is retrieved.earlierVersions.
	earlierVersions map[string][]bankVersion
}

// accountsFor lists the accounts a fetch may touch. Accounts flagged for review are skipped and
// counted: their provider identity is ambiguous, and attributing transactions to a possibly wrong
// source key would be worse than fetching nothing.
func (s *Service) accountsFor(ctx context.Context, connectionID [16]byte) ([]accountTarget, int, error) {
	rows, err := s.database.QueryContext(ctx, `
		SELECT a.source_account_key, a.eb_account_uid, a.fetch_watermark, a.needs_review,
		       c.provider, c.max_historical_days, c.aspsp_name, a.currency
		FROM bank_accounts a JOIN bank_connections c ON c.id = a.connection_id
		WHERE a.connection_id = ? AND a.absent_since IS NULL
		ORDER BY a.created_at
	`, connectionID[:])
	if err != nil {
		return nil, 0, fmt.Errorf("read fetch accounts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	targets := make([]accountTarget, 0, 8)
	skipped := 0
	for rows.Next() {
		var key []byte
		var uid string
		var watermark sql.NullString
		var needsReview int
		var provider string
		var maxHistoricalDays sql.NullInt64
		var bankName, currency string
		if err := rows.Scan(
			&key, &uid, &watermark, &needsReview, &provider, &maxHistoricalDays, &bankName, &currency,
		); err != nil {
			return nil, 0, fmt.Errorf("scan fetch account: %w", err)
		}
		if needsReview != 0 {
			skipped++
			continue
		}
		if len(key) != 16 {
			return nil, 0, errors.New("stored bank account is invalid")
		}
		target := accountTarget{
			connection: connectionID, uid: uid, watermark: watermark.String, provider: provider, bankName: bankName,
			currency: currency,
		}
		if maxHistoricalDays.Valid {
			days := int(maxHistoricalDays.Int64)
			target.maxHistoricalDays = &days
		}
		copy(target.key[:], key)
		target.keyText = envelope.FormatUUID(target.key)
		targets = append(targets, target)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate fetch accounts: %w", err)
	}

	return targets, skipped, nil
}

// assignIdentities gives every normalized row its connector-internal identity: the bank's entry
// reference when it supplied one, and otherwise the canonical content digest plus an occurrence
// index, so two genuinely identical unreferenced rows on the same day stay distinct instead of
// collapsing into one.
type identifiedTransaction struct {
	content envelope.TransactionContent
	digest  string
	kind    string
	id      string
	// matchDate is the provider's purchase date, "" when there is none (see retrieved.matchDates).
	matchDate string
}

// assignIdentities pairs each row with its match date; matchDates may be nil or shorter than
// contents, and a missing entry means no match date.
func assignIdentities(
	contents []envelope.TransactionContent,
	matchDates []string,
) ([]identifiedTransaction, error) {
	identified := make([]identifiedTransaction, 0, len(contents))
	occurrences := make(map[string]int, len(contents))
	for index, content := range contents {
		digest, err := content.Digest()
		if err != nil {
			return nil, err
		}
		row := identifiedTransaction{content: content, digest: digest}
		if index < len(matchDates) {
			row.matchDate = matchDates[index]
		}
		if content.EntryReference != nil {
			row.kind = "reference"
			row.id = *content.EntryReference
		} else {
			index := occurrences[digest]
			occurrences[digest] = index + 1
			row.kind = "content"
			row.id = digest + "#" + strconv.Itoa(index)
		}
		identified = append(identified, row)
	}

	return identified, nil
}

// storeAccount commits one account's rows and its watermark in a single transaction, so a crash
// can never leave the watermark ahead of the data it claims to cover.
func (s *Service) storeAccount(
	ctx context.Context,
	target accountTarget,
	fetched accountRows,
	now time.Time,
) (upsertCounts, error) {
	contents, watermark := fetched.contents, fetched.to
	var counts upsertCounts
	transaction, err := s.database.BeginTx(ctx, nil)
	if err != nil {
		return counts, fmt.Errorf("begin transaction store: %w", err)
	}
	defer func() { _ = transaction.Rollback() }()
	var disconnectedAt sql.NullInt64
	if err := transaction.QueryRowContext(ctx,
		"SELECT disconnected_at FROM bank_connections WHERE id = ?", target.connection[:],
	).Scan(&disconnectedAt); errors.Is(err, sql.ErrNoRows) || disconnectedAt.Valid {
		return upsertCounts{}, ErrConnectionDisconnected
	} else if err != nil {
		return upsertCounts{}, fmt.Errorf("recheck bank connection lifecycle: %w", err)
	}
	dropped, converted, err := resolveAmbiguousReferences(ctx, transaction, target, contents, fetched.earlierVersions, now)
	if err != nil {
		return upsertCounts{}, err
	}
	counts.ambiguous = dropped
	counts.changed = converted
	rows, err := assignIdentities(contents, fetched.matchDates)
	if err != nil {
		return upsertCounts{}, err
	}
	stored, err := loadContentRows(ctx, transaction, target, fetched.from, fetched.to)
	if err != nil {
		return upsertCounts{}, err
	}
	assessment := disappearedRows(stored, contentIdentities(rows), fetched.from, fetched.to)
	found, err := findReplacements(ctx, transaction, target, assessment, stored, rows)
	if err != nil {
		return upsertCounts{}, err
	}
	assessment = assessment.guarded(found.explained)
	if err := markDisappeared(ctx, transaction, target, assessment, now); err != nil {
		return upsertCounts{}, err
	}
	applied, err := applyReplacements(ctx, transaction, target, assessment, found, now)
	if err != nil {
		return upsertCounts{}, err
	}
	// A disappearance that was replaced in this same fetch did not "leave the feed".
	counts.vanished = len(assessment.disappeared) - applied.linkedThisFetch
	if assessment.guardTripped {
		counts.vanishGuardTrips = 1
	}
	for _, row := range rows {
		outcome, err := upsertTransaction(ctx, transaction, target, row, now)
		if err != nil {
			return upsertCounts{}, err
		}
		switch outcome {
		case "inserted":
			counts.inserted++
		case "changed":
			counts.changed++
		default:
			// The converted row already holds the final content, so the ordinary upsert finds it
			// unchanged; it counts as replaced instead.
			if _, replaced := applied.replaced[row.kind+":"+row.id]; replaced {
				counts.replaced++
			} else {
				counts.unchanged++
			}
		}
	}
	if watermark != "" {
		if _, err := transaction.ExecContext(ctx, `
			UPDATE bank_accounts SET fetch_watermark = ?
			WHERE source_account_key = ?
			  AND (fetch_watermark IS NULL OR fetch_watermark < ?)
		`, watermark, target.key[:], watermark); err != nil {
			return upsertCounts{}, fmt.Errorf("advance fetch watermark: %w", err)
		}
	}
	if err := s.guard(ctx, s.beforeCommit); err != nil {
		return upsertCounts{}, err
	}
	if err := transaction.Commit(); err != nil {
		return upsertCounts{}, fmt.Errorf("commit transaction store: %w", err)
	}

	return counts, nil
}

func upsertTransaction(
	ctx context.Context,
	transaction *sql.Tx,
	target accountTarget,
	row identifiedTransaction,
	now time.Time,
) (string, error) {
	var storedDigest string
	err := transaction.QueryRowContext(ctx, `
		SELECT source_content_digest FROM transactions
		WHERE source_account_key = ? AND identity_kind = ? AND identity = ?
	`, target.key[:], row.kind, row.id).Scan(&storedDigest)
	remittance, marshalErr := json.Marshal(remittanceOrEmpty(row.content.RemittanceInformation))
	if marshalErr != nil {
		return "", fmt.Errorf("encode remittance: %w", marshalErr)
	}
	switch {
	case errors.Is(err, sql.ErrNoRows):
		revision, err := nextChangeRevision(ctx, transaction)
		if err != nil {
			return "", err
		}
		if _, err := transaction.ExecContext(ctx, `
			INSERT INTO transactions(
				source_account_key, identity_kind, identity, entry_reference, booking_date,
				value_date, amount_text, currency, credit_debit, status, remittance_json,
				counterparty_name, source_content_digest, first_seen_at, last_changed_at, fetched_at,
				change_revision, transaction_date
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, target.key[:], row.kind, row.id, row.content.EntryReference, row.content.BookingDate,
			row.content.ValueDate, row.content.Amount, row.content.Currency,
			row.content.CreditDebit, row.content.Status, string(remittance),
			row.content.CounterpartyName, row.digest, now.Unix(), now.Unix(), now.Unix(), revision,
			nullableText(row.matchDate),
		); err != nil {
			return "", fmt.Errorf("store transaction: %w", err)
		}

		return "inserted", nil
	case err != nil:
		return "", fmt.Errorf("read stored transaction: %w", err)
	case storedDigest == row.digest:
		// The match date is not exported content, so filling it in is not a change: no new
		// revision, and the row is not re-dated.
		if _, err := transaction.ExecContext(ctx, `
			UPDATE transactions
			SET fetched_at = MAX(fetched_at, ?), transaction_date = COALESCE(transaction_date, ?),
			    vanished_at = NULL
			WHERE source_account_key = ? AND identity_kind = ? AND identity = ?
		`, now.Unix(), nullableText(row.matchDate), target.key[:], row.kind, row.id); err != nil {
			return "", fmt.Errorf("touch transaction: %w", err)
		}

		return "unchanged", nil
	default:
		// Same external identity, different signed content: the row is updated in place and
		// re-dated so the next export carries it again. iOS must treat it as changed at source.
		revision, err := nextChangeRevision(ctx, transaction)
		if err != nil {
			return "", err
		}
		if _, err := transaction.ExecContext(ctx, `
			UPDATE transactions
			SET entry_reference = ?, booking_date = ?, value_date = ?, amount_text = ?,
			    currency = ?, credit_debit = ?, status = ?, remittance_json = ?,
			    counterparty_name = ?, source_content_digest = ?,
			    last_changed_at = MAX(last_changed_at, ?), fetched_at = MAX(fetched_at, ?),
			    change_revision = ?, transaction_date = ?, vanished_at = NULL,
			    supersedes_digest = NULL
			WHERE source_account_key = ? AND identity_kind = ? AND identity = ?
		`, row.content.EntryReference, row.content.BookingDate, row.content.ValueDate,
			row.content.Amount, row.content.Currency, row.content.CreditDebit, row.content.Status,
			string(remittance), row.content.CounterpartyName, row.digest, now.Unix(), now.Unix(), revision,
			nullableText(row.matchDate), target.key[:], row.kind, row.id,
		); err != nil {
			return "", fmt.Errorf("update changed transaction: %w", err)
		}

		return "changed", nil
	}
}

// nullableText stores "" as NULL.
func nullableText(value string) any {
	if value == "" {
		return nil
	}

	return value
}

func remittanceOrEmpty(lines []string) []string {
	if lines == nil {
		return []string{}
	}

	return lines
}

// window is the range a fetch requests: the account watermark minus the overlap, or the initial
// history on a first fetch. The overlap is free because both sides deduplicate by identity.
//
// A watermark later than today, left by a run with the host clock in the future, counts as today,
// so it cannot shrink every later window to a single day until real time catches up.
func window(watermark string, schedule Schedule, now time.Time) (string, string) {
	today := now.UTC().Truncate(24 * time.Hour)
	from := today.AddDate(0, 0, -schedule.InitialHistoryDays)
	if parsed, err := time.Parse(dateLayout, watermark); err == nil {
		if parsed.After(today) {
			parsed = today
		}
		from = parsed.AddDate(0, 0, -min(overlapDays, schedule.InitialHistoryDays))
	}
	if from.After(today) {
		from = today
	}

	return from.Format(dateLayout), today.Format(dateLayout)
}
