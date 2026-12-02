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

// applyReplacements links the account's disappeared rows with the rows this response would insert
// as new, and turns each stored provisional row into its final version in place. It runs inside the
// account's store transaction, after disappearance was marked and before the ordinary upsert.
//
// The disappeared side is every stored content row that has left the feed: the ones this fetch just
// marked and the ones an earlier fetch marked, as long as this response does not carry them. When
// the sanity guard tripped, the response is treated as incomplete and nothing is linked.
func applyReplacements(
	ctx context.Context,
	transaction *sql.Tx,
	target accountTarget,
	assessment vanishAssessment,
	stored []storedContentRow,
	incoming []identifiedTransaction,
	now time.Time,
) (appliedReplacements, error) {
	applied := appliedReplacements{replaced: map[string]struct{}{}}
	if assessment.guardTripped {
		return applied, nil
	}
	present := make(map[string]struct{}, len(incoming))
	for _, row := range incoming {
		if row.kind == "content" {
			present[row.id] = struct{}{}
		}
	}
	newlyMarked := make(map[string]struct{}, len(assessment.disappeared))
	for _, row := range assessment.disappeared {
		newlyMarked[row.identity] = struct{}{}
	}
	goneByIdentity := make(map[string]storedContentRow)
	var gone []linkRow
	for _, row := range stored {
		_, marked := newlyMarked[row.identity]
		if !row.vanished && !marked {
			continue
		}
		if _, returned := present[row.identity]; returned {
			continue
		}
		goneByIdentity[row.identity] = row
		gone = append(gone, row.linkRow())
	}
	if len(gone) == 0 {
		return applied, nil
	}

	freshByIdentity := make(map[string]identifiedTransaction)
	var fresh []linkRow
	for _, row := range incoming {
		if row.matchDate == "" {
			continue
		}
		exists, err := storedRowExists(ctx, transaction, target, row.kind, row.id)
		if err != nil {
			return applied, err
		}
		if exists {
			continue
		}
		view := row.linkRow()
		freshByIdentity[view.identity] = row
		fresh = append(fresh, view)
	}

	for _, pair := range linkReplacements(gone, fresh) {
		previous, final := goneByIdentity[pair.disappeared], freshByIdentity[pair.replacement]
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

func storedRowExists(
	ctx context.Context,
	transaction *sql.Tx,
	target accountTarget,
	kind, identity string,
) (bool, error) {
	var found int
	err := transaction.QueryRowContext(ctx, `
		SELECT 1 FROM transactions
		WHERE source_account_key = ? AND identity_kind = ? AND identity = ?
	`, target.key[:], kind, identity).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check stored transaction: %w", err)
	}

	return true, nil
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
