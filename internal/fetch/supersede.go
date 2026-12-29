package fetch

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// appliedReplacements is what linking changed in one account's store transaction.
type appliedReplacements struct {
	// replaced holds the "kind:id" of every final row that took over a stored provisional row, so
	// the ordinary upsert that follows can count it as replaced instead of unchanged.
	replaced map[string]struct{}
	// linkedThisFetch counts the replaced rows that were marked as disappeared by this very fetch,
	// so the "left the feed" figure excludes them. Rows marked by an earlier fetch were counted then.
	linkedThisFetch int
}

// foundReplacements is how one response explains the rows that left the feed.
type foundReplacements struct {
	// pairs are the disappeared rows to turn into the rows this response would insert as new.
	pairs           []replacementPair
	goneByIdentity  map[string]storedContentRow
	freshByIdentity map[string]identifiedTransaction
	// explained holds the identities of the disappeared rows whose final version this response
	// carries: those in pairs, and those whose final version is already stored as a row of its own.
	explained map[string]struct{}
}

// findReplacements looks for the final versions of the account's disappeared rows in this response.
// It only reads.
//
// The disappeared side is every stored content row that has left the feed: the ones the assessment
// found now and the ones an earlier fetch marked, as long as this response does not carry them.
func findReplacements(
	ctx context.Context,
	transaction *sql.Tx,
	target accountTarget,
	assessment vanishAssessment,
	stored []storedContentRow,
	incoming []identifiedTransaction,
) (foundReplacements, error) {
	found := foundReplacements{
		goneByIdentity:  map[string]storedContentRow{},
		freshByIdentity: map[string]identifiedTransaction{},
		explained:       map[string]struct{}{},
	}
	present := contentIdentities(incoming)
	newlyGone := assessment.identities()
	var gone []linkRow
	for _, row := range stored {
		if _, unmarked := newlyGone[row.identity]; !row.vanished && !unmarked {
			continue
		}
		if _, returned := present[row.identity]; returned {
			continue
		}
		found.goneByIdentity[row.identity] = row
		gone = append(gone, row.linkRow())
	}
	if len(gone) == 0 {
		return found, nil
	}

	// settled are final rows that are stored already without having replaced anything.
	var fresh, settled []linkRow
	for _, row := range incoming {
		if row.matchDate == "" {
			continue
		}
		exists, replacedAnother, err := storedRowState(ctx, transaction, target, row.kind, row.id)
		if err != nil {
			return foundReplacements{}, err
		}
		view := row.linkRow()
		switch {
		case !exists:
			found.freshByIdentity[view.identity] = row
			fresh = append(fresh, view)
		case row.kind == "reference" && !replacedAnother:
			settled = append(settled, view)
		}
	}

	found.pairs = linkReplacements(gone, fresh)
	for _, pair := range found.pairs {
		found.explained[pair.disappeared] = struct{}{}
	}
	// A row whose final version was stored beside it can no longer be linked, because the phone
	// knows both. It still left for a known reason, so it must not hold the guard tripped and keep
	// later rows from linking.
	var unlinked []linkRow
	for _, row := range gone {
		if _, linked := found.explained[row.identity]; !linked {
			unlinked = append(unlinked, row)
		}
	}
	for _, pair := range linkReplacements(unlinked, settled) {
		found.explained[pair.disappeared] = struct{}{}
	}

	return found, nil
}

// applyReplacements turns each linked provisional row into its final version in place. It runs
// inside the account's store transaction, after disappearance was marked and before the ordinary
// upsert. When the sanity guard tripped, the response is treated as incomplete and nothing is
// linked.
func applyReplacements(
	ctx context.Context,
	transaction *sql.Tx,
	target accountTarget,
	assessment vanishAssessment,
	found foundReplacements,
	now time.Time,
) (appliedReplacements, error) {
	applied := appliedReplacements{replaced: map[string]struct{}{}}
	if assessment.guardTripped {
		return applied, nil
	}
	newlyMarked := assessment.identities()
	for _, pair := range found.pairs {
		previous, final := found.goneByIdentity[pair.disappeared], found.freshByIdentity[pair.replacement]
		if previous.digest == final.digest {
			continue
		}
		if err := convertProvisionalRow(ctx, transaction, target, previous, final, now); err != nil {
			return appliedReplacements{}, err
		}
		applied.replaced[final.kind+":"+final.id] = struct{}{}
		if _, marked := newlyMarked[previous.identity]; marked {
			applied.linkedThisFetch++
		}
	}

	return applied, nil
}

// storedRowState reports whether the row is stored, and whether it took over a provisional row.
func storedRowState(
	ctx context.Context,
	transaction *sql.Tx,
	target accountTarget,
	kind, identity string,
) (exists, replacedAnother bool, err error) {
	err = transaction.QueryRowContext(ctx, `
		SELECT supersedes_digest IS NOT NULL FROM transactions
		WHERE source_account_key = ? AND identity_kind = ? AND identity = ?
	`, target.key[:], kind, identity).Scan(&replacedAnother)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("check stored transaction: %w", err)
	}

	return true, replacedAnother, nil
}

// convertProvisionalRow gives the stored provisional row the final row's identity and content. The
// row keeps its first_seen_at, gets a new change revision so the next export carries it, remembers
// the digest it was last exported with, and stops being marked as disappeared.
func convertProvisionalRow(
	ctx context.Context,
	transaction *sql.Tx,
	target accountTarget,
	previous storedContentRow,
	final identifiedTransaction,
	now time.Time,
) error {
	revision, err := nextChangeRevision(ctx, transaction)
	if err != nil {
		return err
	}
	remittance, err := json.Marshal(remittanceOrEmpty(final.content.RemittanceInformation))
	if err != nil {
		return fmt.Errorf("encode remittance: %w", err)
	}
	result, err := transaction.ExecContext(ctx, `
		UPDATE transactions
		SET identity_kind = ?, identity = ?, entry_reference = ?, booking_date = ?, value_date = ?,
		    amount_text = ?, currency = ?, credit_debit = ?, status = ?, remittance_json = ?,
		    counterparty_name = ?, source_content_digest = ?, transaction_date = ?,
		    supersedes_digest = ?, vanished_at = NULL,
		    last_changed_at = MAX(last_changed_at, ?), fetched_at = MAX(fetched_at, ?),
		    change_revision = ?
		WHERE source_account_key = ? AND identity_kind = 'content' AND identity = ?
	`, final.kind, final.id, final.content.EntryReference, final.content.BookingDate,
		final.content.ValueDate, final.content.Amount, final.content.Currency,
		final.content.CreditDebit, final.content.Status, string(remittance),
		final.content.CounterpartyName, final.digest, nullableText(final.matchDate),
		previous.digest, now.Unix(), now.Unix(), revision, target.key[:], previous.identity)
	if err != nil {
		return fmt.Errorf("replace provisional transaction: %w", err)
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return fmt.Errorf("replace provisional transaction touched %d rows: %w", changed, err)
	}

	return nil
}
