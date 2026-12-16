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

// resolveAmbiguousReferences makes reference reuse durable. A collision is detected either inside
// this provider response or against a previously stored transaction with a different booking date.
// Once detected, the reference stays unusable across every later fetch. A later version of the same
// financial event under a stored reference is a correction, not a collision.
func resolveAmbiguousReferences(
	ctx context.Context,
	transaction *sql.Tx,
	target accountTarget,
	contents []envelope.TransactionContent,
	earlierVersions map[string][]bankVersion,
	now time.Time,
) (dropped, converted int, err error) {
	occurrences := make(map[string]int, len(contents))
	first := make(map[string]envelope.TransactionContent, len(contents))
	for _, content := range contents {
		if content.EntryReference == nil {
			continue
		}
		reference := *content.EntryReference
		occurrences[reference]++
		if occurrences[reference] == 1 {
			first[reference] = content
		}
	}

	ambiguous := make(map[string]struct{})
	for reference, count := range occurrences {
		collision, detectErr := referenceIsAmbiguous(
			ctx, transaction, target, reference, first[reference], count, earlierVersions[reference])
		if detectErr != nil {
			return 0, 0, detectErr
		}
		if !collision {
			continue
		}
		if _, execErr := transaction.ExecContext(ctx, `
			INSERT OR IGNORE INTO transaction_reference_collisions(
				source_account_key, entry_reference, detected_at
			) VALUES (?, ?, ?)
		`, target.key[:], reference, now.Unix()); execErr != nil {
			return 0, 0, fmt.Errorf("record ambiguous transaction reference: %w", execErr)
		}
		changed, migrateErr := migrateReferencedTransaction(ctx, transaction, target, reference, now)
		if migrateErr != nil {
			return 0, 0, migrateErr
		}
		if changed {
			converted++
		}
		ambiguous[reference] = struct{}{}
	}
	for index := range contents {
		reference := contents[index].EntryReference
		if reference == nil {
			continue
		}
		if _, collision := ambiguous[*reference]; collision {
			contents[index].EntryReference = nil
			dropped++
		}
	}

	return dropped, converted, nil
}

func referenceIsAmbiguous(
	ctx context.Context,
	transaction *sql.Tx,
	target accountTarget,
	reference string,
	incoming envelope.TransactionContent,
	occurrences int,
	earlier []bankVersion,
) (bool, error) {
	if occurrences > 1 {
		return true, nil
	}
	var known bool
	if err := transaction.QueryRowContext(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM transaction_reference_collisions
			WHERE source_account_key = ? AND entry_reference = ?
		)
	`, target.key[:], reference).Scan(&known); err != nil {
		return false, fmt.Errorf("read ambiguous transaction reference: %w", err)
	}
	if known {
		return true, nil
	}
	var stored storedEvent
	err := transaction.QueryRowContext(ctx, `
		SELECT booking_date, value_date, amount_text, currency, credit_debit FROM transactions
		WHERE source_account_key = ? AND identity_kind = 'reference' AND identity = ?
	`, target.key[:], reference).Scan(
		&stored.bookingDate, &stored.valueDate, &stored.amount, &stored.currency, &stored.creditDebit,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read referenced transaction: %w", err)
	}

	// A bank may rewrite a card payment under the same reference with a later booking date; the
	// stored row is then the earlier version of the same event, a provider correction.
	if stored.isEarlierVersionOf(incoming, target.provider) || stored.provenEarlierBy(earlier) {
		return false, nil
	}

	// A provider correction may change signed content under one reference, but moving that
	// reference to a different booking date is incompatible with one financial event.
	return stored.bookingDate != incoming.BookingDate, nil
}

// storedEvent is the part of a stored row that identifies its financial event. Counterparty
// account identifiers are not stored, so across fetches the match is on these fields alone.
type storedEvent struct {
	bookingDate string
	valueDate   sql.NullString
	amount      string
	currency    string
	creditDebit string
}

// isEarlierVersionOf reports whether incoming is a later booking of the stored event, which the
// upsert then rewrites in place. Getting this wrong loses a real payment silently, so it is held
// to more than equal money fields (review F-20):
//
//   - both rows must carry the same value date. A bank that reuses one mandate reference for a
//     fixed monthly amount and sends no value date would otherwise turn January's stored payment
//     into February's;
//   - the later booking must fall within linkWindowDays, the bound the provisional-row rule uses
//     for the same bank behaviour;
//   - never for GoCardless. Its references are reused across unrelated rows, so the in-response
//     rule requires the same transaction ID (sameEvent), and no transaction ID is stored to
//     compare across fetches.
//
// A row that fails falls through to the collision rule, which keeps both rows.
func (e storedEvent) isEarlierVersionOf(incoming envelope.TransactionContent, provider string) bool {
	if provider == providerGoCardless || !e.valueDate.Valid || incoming.ValueDate == nil ||
		*incoming.ValueDate != e.valueDate.String {
		return false
	}
	if incoming.Amount != e.amount || incoming.Currency != e.currency ||
		incoming.CreditDebit != e.creditDebit {
		return false
	}
	from, err := time.Parse(dateLayout, e.bookingDate)
	if err != nil {
		return false
	}
	booked, err := time.Parse(dateLayout, incoming.BookingDate)
	if err != nil {
		return false
	}

	return booked.After(from) && !booked.After(from.AddDate(0, 0, linkWindowDays))
}

// provenEarlierBy reports whether this response itself carried the stored row as a version it
// dropped in favour of the row it kept under the same reference. That proof used the in-response
// rule, transaction ID included, so it holds for GoCardless too.
func (e storedEvent) provenEarlierBy(earlier []bankVersion) bool {
	for _, version := range earlier {
		storedValueDate := ""
		if e.valueDate.Valid {
			storedValueDate = e.valueDate.String
		}
		if version.bookingDate == e.bookingDate && version.amount == e.amount &&
			version.currency == e.currency && version.creditDebit == e.creditDebit &&
			version.valueDate == storedValueDate {
			return true
		}
	}

	return false
}

func migrateReferencedTransaction(
	ctx context.Context,
	transaction *sql.Tx,
	target accountTarget,
	reference string,
	now time.Time,
) (bool, error) {
	content := envelope.TransactionContent{SourceAccountKey: target.keyText}
	var valueDate, counterparty sql.NullString
	var remittance string
	err := transaction.QueryRowContext(ctx, `
		SELECT booking_date, value_date, amount_text, currency, credit_debit, status,
		       remittance_json, counterparty_name
		FROM transactions
		WHERE source_account_key = ? AND identity_kind = 'reference' AND identity = ?
	`, target.key[:], reference).Scan(
		&content.BookingDate, &valueDate, &content.Amount, &content.Currency,
		&content.CreditDebit, &content.Status, &remittance, &counterparty,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read reused-reference transaction: %w", err)
	}
	if valueDate.Valid {
		content.ValueDate = &valueDate.String
	}
	if counterparty.Valid {
		content.CounterpartyName = &counterparty.String
	}
	if err := json.Unmarshal([]byte(remittance), &content.RemittanceInformation); err != nil {
		return false, fmt.Errorf("decode reused-reference remittance: %w", err)
	}
	digest, err := content.Digest()
	if err != nil {
		return false, fmt.Errorf("digest reused-reference transaction: %w", err)
	}
	identity, err := availableContentIdentity(ctx, transaction, target.key, digest)
	if err != nil {
		return false, err
	}
	revision, err := nextChangeRevision(ctx, transaction)
	if err != nil {
		return false, err
	}
	if _, err := transaction.ExecContext(ctx, `
		UPDATE transactions
		SET identity_kind = 'content', identity = ?, entry_reference = NULL,
		    source_content_digest = ?, last_changed_at = MAX(last_changed_at, ?),
		    fetched_at = MAX(fetched_at, ?),
		    change_revision = ?
		WHERE source_account_key = ? AND identity_kind = 'reference' AND identity = ?
	`, identity, digest, now.Unix(), now.Unix(), revision, target.key[:], reference); err != nil {
		return false, fmt.Errorf("preserve reused-reference transaction: %w", err)
	}

	return true, nil
}

func availableContentIdentity(
	ctx context.Context,
	transaction *sql.Tx,
	accountKey [16]byte,
	digest string,
) (string, error) {
	for occurrence := 0; ; occurrence++ {
		identity := digest + "#" + strconv.Itoa(occurrence)
		var exists bool
		if err := transaction.QueryRowContext(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM transactions
				WHERE source_account_key = ? AND identity_kind = 'content' AND identity = ?
			)
		`, accountKey[:], identity).Scan(&exists); err != nil {
			return "", fmt.Errorf("check content transaction identity: %w", err)
		}
		if !exists {
			return identity, nil
		}
	}
}

func nextChangeRevision(ctx context.Context, transaction *sql.Tx) (int64, error) {
	var revision int64
	if err := transaction.QueryRowContext(ctx, `
		UPDATE transaction_revision_state
		SET last_revision = last_revision + 1
		WHERE singleton = 1
		RETURNING last_revision
	`).Scan(&revision); err != nil {
		return 0, fmt.Errorf("allocate transaction change revision: %w", err)
	}

	return revision, nil
}
