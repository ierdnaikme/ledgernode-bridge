package vault

import (
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/export"
	"github.com/ierdnaikme/ledgernode-bridge/internal/outbox"
	protooutbox "github.com/ierdnaikme/ledgernode-bridge/internal/proto/outbox"
	"github.com/ierdnaikme/ledgernode-bridge/internal/version"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// RejectOutcome is what one reject did.
type RejectOutcome struct {
	// Accounts and Rows count the names that were usable and are now left out.
	Accounts, Rows int
	// Paused reports that nothing usable was named, so builds are paused.
	Paused bool
}

// applyReject applies a checked reject of batch n of the open delivery d, whose batches before n are
// acknowledged (spec/outbox.md, section 7). Batches n to N end void and the phone's watermark stays at
// the end of batch n-1. Each named account Bridge holds, and each named row it finds anywhere in the
// database by the digest the phone received, is left out of every later batch, unless it is left
// out already. When nothing usable was named, builds are paused. Both states record Bridge's version
// and the app's, and end when either changes (EndLeftOut).
func applyReject(ctx context.Context, tx *sql.Tx, d outbox.Delivery, st *protooutbox.Statement, now time.Time) (RejectOutcome, error) {
	var out RejectOutcome
	if err := outbox.MarkVoid(ctx, tx, d.ID, now); err != nil {
		return out, fmt.Errorf("vault: void the rejected delivery: %w", err)
	}
	end, err := outbox.Watermark(ctx, tx, d.Recipient)
	if err != nil {
		return out, err
	}
	at := now.Unix()
	for _, name := range st.NamedAccounts {
		key, err := wire.ParseUUID(name)
		if err != nil {
			continue
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO left_out_accounts(source_account_key, reason, bridge_version,
            app_version, after_revision, left_out_at)
            SELECT source_account_key, ?, ?, ?, ?, ? FROM bank_accounts WHERE source_account_key = ?
              AND NOT EXISTS (SELECT 1 FROM left_out_accounts WHERE source_account_key = ?)`,
			st.Reason, version.Bridge, st.AppVersion, end, at, key.Bytes(), key.Bytes())
		if err != nil {
			return out, fmt.Errorf("vault: leave an account out: %w", err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			out.Accounts++
		}
	}
	for _, named := range st.NamedRows {
		stored, err := export.StoredDigests(ctx, tx, named)
		if err != nil {
			return out, err
		}
		for _, digest := range stored {
			raw, err := hex.DecodeString(digest)
			if err != nil {
				return out, err
			}
			res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO left_out_rows(source_content_digest, reason,
                bridge_version, app_version, left_out_at) VALUES (?, ?, ?, ?, ?)`,
				raw, st.Reason, version.Bridge, st.AppVersion, at)
			if err != nil {
				return out, fmt.Errorf("vault: leave a row out: %w", err)
			}
			if n, _ := res.RowsAffected(); n > 0 {
				out.Rows++
			}
		}
	}
	if out.Accounts == 0 && out.Rows == 0 {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO builds_paused(singleton, reason, bridge_version,
            app_version, paused_at) VALUES (1, ?, ?, ?, ?)`, st.Reason, version.Bridge, st.AppVersion, at); err != nil {
			return out, fmt.Errorf("vault: pause builds: %w", err)
		}
		out.Paused = true
	}
	return out, nil
}

// LeftOutEnded is what EndLeftOut ended.
type LeftOutEnded struct {
	// Accounts, Rows and Paused count the states ended; Renumbered the rows given new change numbers.
	Accounts, Rows, Renumbered int
	Paused                     bool
}

// EndLeftOut ends the states a reject left once Bridge's version or the app's differs from the one
// recorded: builds pause no more, and rows and accounts are no longer left out. Every row named, and
// every row of a named account changed after the end of the batch before the rejected one, gets a
// new change number, so it is sent again whatever the phone's watermark says. A row left out because
// its context passes the cap carries no app version and ends with a new Bridge version alone. When
// something ended, the gate is written again.
func (s *Session) EndLeftOut(ctx context.Context, bridgeVersion, appVersion string) (LeftOutEnded, error) {
	var out LeftOutEnded
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `DELETE FROM builds_paused WHERE bridge_version <> ? OR app_version <> ?`,
		bridgeVersion, appVersion)
	if err != nil {
		return out, fmt.Errorf("vault: end paused builds: %w", err)
	}
	n, _ := res.RowsAffected()
	out.Paused = n > 0

	// The rows to send again, by rowid, in their old change order.
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE IF NOT EXISTS renumber(id INTEGER PRIMARY KEY)`); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM temp.renumber`); err != nil {
		return out, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO temp.renumber(id)
        SELECT t.rowid FROM transactions t JOIN left_out_accounts a ON a.source_account_key = t.source_account_key
        WHERE (a.bridge_version <> ?1 OR a.app_version <> ?2) AND t.change_revision > a.after_revision`,
		bridgeVersion, appVersion); err != nil {
		return out, fmt.Errorf("vault: find a left-out account's rows: %w", err)
	}
	if res, err = tx.ExecContext(ctx, `DELETE FROM left_out_accounts WHERE bridge_version <> ? OR app_version <> ?`,
		bridgeVersion, appVersion); err != nil {
		return out, fmt.Errorf("vault: end left-out accounts: %w", err)
	}
	n, _ = res.RowsAffected()
	out.Accounts = int(n)
	const rowsEnded = `r.bridge_version <> ?1 OR (r.app_version IS NOT NULL AND r.app_version <> ?2)`
	if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO temp.renumber(id)
        SELECT t.rowid FROM transactions t JOIN left_out_rows r
          ON lower(hex(r.source_content_digest)) = t.source_content_digest
        WHERE t.change_revision > 0 AND (`+rowsEnded+`)`, bridgeVersion, appVersion); err != nil {
		return out, fmt.Errorf("vault: find left-out rows: %w", err)
	}
	if res, err = tx.ExecContext(ctx, `DELETE FROM left_out_rows
        WHERE bridge_version <> ?1 OR (app_version IS NOT NULL AND app_version <> ?2)`, bridgeVersion, appVersion); err != nil {
		return out, fmt.Errorf("vault: end left-out rows: %w", err)
	}
	n, _ = res.RowsAffected()
	out.Rows = int(n)

	// New change numbers above the last one, in the rows' old order.
	if out.Renumbered, err = renumber(ctx, tx); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM temp.renumber`); err != nil {
		return out, err
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	if out.Paused || out.Accounts > 0 || out.Rows > 0 {
		return out, s.repairGate(ctx)
	}
	return out, nil
}

// renumber gives the rows listed in temp.renumber new change numbers after the last one, in their
// old order, and returns how many.
func renumber(ctx context.Context, tx *sql.Tx) (int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT t.rowid FROM temp.renumber r JOIN transactions t ON t.rowid = r.id
        ORDER BY t.change_revision, t.rowid`)
	if err != nil {
		return 0, fmt.Errorf("vault: list rows to number again: %w", err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	var last int64
	if err := tx.QueryRowContext(ctx, `SELECT last_revision FROM transaction_revision_state WHERE singleton = 1`).
		Scan(&last); err != nil {
		return 0, err
	}
	for i, id := range ids {
		if _, err := tx.ExecContext(ctx, `UPDATE transactions SET change_revision = ? WHERE rowid = ?`,
			last+int64(i)+1, id); err != nil {
			return 0, fmt.Errorf("vault: number a row again: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE transaction_revision_state SET last_revision = ? WHERE singleton = 1`,
		last+int64(len(ids))); err != nil {
		return 0, err
	}
	return len(ids), nil
}
