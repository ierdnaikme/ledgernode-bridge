package outbox

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Summary is what the admin page's outbox page shows: what waits for the phone, what a reject left
// out and why, and whether builds are paused. It holds no row's content.
type Summary struct {
	Waiting      []WaitingDelivery
	LastSettled  *time.Time
	LeftOut      []LeftOutAccount
	RowsLeftOut  []LeftOutRows
	BuildsPaused *Paused
}

// WaitingDelivery is a delivery that is building or open.
type WaitingDelivery struct {
	ID        wire.UUID
	State     string // "building" or "open"
	CreatedAt time.Time
	LastAckAt *time.Time
	VoidAt    time.Time // when it ends void unless acknowledged
	Batches   []WaitingBatch
}

// WaitingBatch is one batch of a delivery.
type WaitingBatch struct {
	Number int
	Size   int64
	Rows   int
	Acked  bool
}

// LeftOutAccount is an account whose rows a reject left out.
type LeftOutAccount struct {
	Name          string // the account's name and masked number, as the banks page shows them
	Reason        string
	BridgeVersion string
	AppVersion    string
	At            time.Time
}

// LeftOutRows counts the rows left out for one reason and pair of versions.
type LeftOutRows struct {
	Reason        string
	BridgeVersion string
	AppVersion    string // "" for a row left out by Bridge itself (context_cap)
	Count         int
}

// Paused is why builds wait.
type Paused struct {
	Reason        string
	BridgeVersion string
	AppVersion    string
	At            time.Time
}

// ReadSummary reads the outbox page's facts.
func ReadSummary(ctx context.Context, db *sql.DB) (Summary, error) {
	var s Summary
	rows, err := db.QueryContext(ctx, `SELECT delivery_id, state, created_at, last_ack_at FROM deliveries
        WHERE state IN ('building', 'open') ORDER BY created_at, delivery_id`)
	if err != nil {
		return s, err
	}
	for rows.Next() {
		var id []byte
		var d WaitingDelivery
		var created int64
		var lastAck sql.NullInt64
		if err := rows.Scan(&id, &d.State, &created, &lastAck); err != nil {
			_ = rows.Close()
			return s, err
		}
		d.ID, d.CreatedAt = wire.UUID(id), time.Unix(created, 0).UTC()
		from := d.CreatedAt
		if lastAck.Valid {
			t := time.Unix(lastAck.Int64, 0).UTC()
			d.LastAckAt, from = &t, t
		}
		d.VoidAt = from.Add(VoidAfter)
		s.Waiting = append(s.Waiting, d)
	}
	if err := closeRows(rows); err != nil {
		return s, err
	}
	for i := range s.Waiting {
		if s.Waiting[i].Batches, err = waitingBatches(ctx, db, s.Waiting[i].ID); err != nil {
			return s, err
		}
	}

	var settled sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT max(ended_at) FROM deliveries WHERE state = 'settled'`).Scan(&settled); err != nil {
		return s, err
	}
	if settled.Valid {
		t := time.Unix(settled.Int64, 0).UTC()
		s.LastSettled = &t
	}

	rows, err = db.QueryContext(ctx, `SELECT coalesce(a.name, ''), coalesce(a.iban_masked, ''), l.reason, l.bridge_version,
        l.app_version, l.left_out_at FROM left_out_accounts l
        LEFT JOIN bank_accounts a ON a.source_account_key = l.source_account_key
        ORDER BY l.left_out_at, l.source_account_key`)
	if err != nil {
		return s, err
	}
	for rows.Next() {
		var a LeftOutAccount
		var name, mask string
		var at int64
		if err := rows.Scan(&name, &mask, &a.Reason, &a.BridgeVersion, &a.AppVersion, &at); err != nil {
			_ = rows.Close()
			return s, err
		}
		a.Name, a.At = accountLabel(name, mask), time.Unix(at, 0).UTC()
		s.LeftOut = append(s.LeftOut, a)
	}
	if err := closeRows(rows); err != nil {
		return s, err
	}

	rows, err = db.QueryContext(ctx, `SELECT reason, bridge_version, coalesce(app_version, ''), count(*) FROM left_out_rows
        GROUP BY reason, bridge_version, app_version ORDER BY reason, bridge_version, app_version`)
	if err != nil {
		return s, err
	}
	for rows.Next() {
		var r LeftOutRows
		if err := rows.Scan(&r.Reason, &r.BridgeVersion, &r.AppVersion, &r.Count); err != nil {
			_ = rows.Close()
			return s, err
		}
		s.RowsLeftOut = append(s.RowsLeftOut, r)
	}
	if err := closeRows(rows); err != nil {
		return s, err
	}

	var p Paused
	var at int64
	err = db.QueryRowContext(ctx, `SELECT reason, bridge_version, app_version, paused_at FROM builds_paused WHERE singleton = 1`).
		Scan(&p.Reason, &p.BridgeVersion, &p.AppVersion, &at)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return s, err
	default:
		p.At = time.Unix(at, 0).UTC()
		s.BuildsPaused = &p
	}
	return s, nil
}

func waitingBatches(ctx context.Context, db *sql.DB, delivery wire.UUID) ([]WaitingBatch, error) {
	rows, err := db.QueryContext(ctx, `SELECT number, size, row_count, acked_at IS NOT NULL FROM batches
        WHERE delivery_id = ? ORDER BY number`, delivery.Bytes())
	if err != nil {
		return nil, err
	}
	var out []WaitingBatch
	for rows.Next() {
		var b WaitingBatch
		if err := rows.Scan(&b.Number, &b.Size, &b.Rows, &b.Acked); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, b)
	}
	return out, closeRows(rows)
}

func closeRows(rows *sql.Rows) error {
	err := rows.Err()
	if cerr := rows.Close(); err == nil {
		err = cerr
	}
	return err
}

// accountLabel names an account by its name and masked number; an account the database no longer
// holds is "a removed account".
func accountLabel(name, mask string) string {
	switch {
	case name == "" && mask == "":
		return "a removed account"
	case mask == "":
		return name
	case name == "":
		return mask
	}
	return name + " " + mask
}
