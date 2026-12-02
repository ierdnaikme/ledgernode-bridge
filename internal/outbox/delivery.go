// Package outbox keeps the deliveries of batches to the paired phone (spec/outbox.md). The database
// decides everything; the files in the outbox and the manifest are copies of its rows.
package outbox

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// State is a delivery's state (spec/outbox.md, section 1).
type State string

// Delivery states.
const (
	Building State = "building"
	Open     State = "open"
	Settled  State = "settled"
	Void     State = "void"
)

// Limits of a delivery (spec/outbox.md, sections 1 and 2).
const (
	// VoidAfter is how long a delivery stays open after the last acknowledgement that was applied,
	// or after its creation if none was.
	VoidAfter = 30 * 24 * time.Hour
	// MaxBatches is the most batches one delivery has.
	MaxBatches = 256
	// MaxRows is the most rows in one batch, overlap and context rows included.
	MaxRows = 10_000
)

var (
	// ErrNoNewRows reports a sync that found nothing new: it makes no delivery.
	ErrNoNewRows = errors.New("outbox: no new rows")
	// ErrLive reports a second delivery while one is building or open for the pairing.
	ErrLive = errors.New("outbox: a delivery is already building or open")
	// ErrTransition reports a change the delivery's state does not allow.
	ErrTransition = errors.New("outbox: the delivery's state does not allow this")
	// ErrBatches reports a list of batches that is not 1 to N without a gap, or too long.
	ErrBatches = errors.New("outbox: the batches are not 1 to N")
	// ErrNotPaired reports a recipient with no outbox row.
	ErrNotPaired = errors.New("outbox: the recipient has no outbox")
)

// DB is what the delivery functions need: a *sql.Tx, or a *sql.DB.
type DB interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Delivery is one delivery's row.
type Delivery struct {
	ID         wire.UUID
	Recipient  wire.UUID
	State      State
	CreatedAt  time.Time
	LastAckAt  time.Time // zero when no acknowledgement was applied
	EndedAt    time.Time // zero while building or open
	BatchCount int
	// FromRevision and ToRevision bound the delivery's new rows: change revisions above
	// FromRevision and at most ToRevision.
	FromRevision int64
	ToRevision   int64
}

// Batch is one batch's row.
type Batch struct {
	ExportID wire.UUID
	Number   int
	Size     int64
	SHA256   [32]byte
	RowCount int
	// FirstRevision and LastRevision bound the new rows the batch carries; overlap and context
	// rows are older and outside the range.
	FirstRevision int64
	LastRevision  int64
	AckedAt       time.Time // zero until acknowledged
}

const deliveryColumns = `delivery_id, recipient_id, state, created_at, last_ack_at, ended_at, batch_count,
    from_revision, to_revision`

func scanDelivery(row interface{ Scan(...any) error }) (Delivery, error) {
	var d Delivery
	var id, recipient []byte
	var state string
	var created int64
	var lastAck, ended sql.NullInt64
	if err := row.Scan(&id, &recipient, &state, &created, &lastAck, &ended, &d.BatchCount,
		&d.FromRevision, &d.ToRevision); err != nil {
		return Delivery{}, err
	}
	if len(id) != 16 || len(recipient) != 16 {
		return Delivery{}, errors.New("outbox: a stored delivery is not valid")
	}
	d.ID, d.Recipient, d.State = wire.UUID(id), wire.UUID(recipient), State(state)
	d.CreatedAt = time.Unix(created, 0).UTC()
	if lastAck.Valid {
		d.LastAckAt = time.Unix(lastAck.Int64, 0).UTC()
	}
	if ended.Valid {
		d.EndedAt = time.Unix(ended.Int64, 0).UTC()
	}
	return d, nil
}

// Get reads one delivery.
func Get(ctx context.Context, db DB, id wire.UUID) (Delivery, error) {
	return scanDelivery(db.QueryRowContext(ctx, `SELECT `+deliveryColumns+` FROM deliveries WHERE delivery_id = ?`, id.Bytes()))
}

// Live returns the pairing's building or open delivery; ok is false when there is none.
func Live(ctx context.Context, db DB, recipient wire.UUID) (d Delivery, ok bool, err error) {
	d, err = scanDelivery(db.QueryRowContext(ctx, `SELECT `+deliveryColumns+` FROM deliveries
        WHERE recipient_id = ? AND state IN ('building', 'open')`, recipient.Bytes()))
	if errors.Is(err, sql.ErrNoRows) {
		return Delivery{}, false, nil
	}
	return d, err == nil, err
}

// Watermark is the end of the last batch the pairing's phone acknowledged.
func Watermark(ctx context.Context, db DB, recipient wire.UUID) (int64, error) {
	var w int64
	err := db.QueryRowContext(ctx, `SELECT watermark FROM pairing_outbox WHERE recipient_id = ?`, recipient.Bytes()).Scan(&w)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotPaired
	}
	return w, err
}

// Begin starts a building delivery for the pairing over the rows changed after its watermark, up to
// the database's last change revision. It makes nothing when there is no such row (ErrNoNewRows),
// or when a delivery is already building or open (ErrLive).
func Begin(ctx context.Context, db DB, recipient wire.UUID, now time.Time) (Delivery, error) {
	if _, live, err := Live(ctx, db, recipient); err != nil {
		return Delivery{}, err
	} else if live {
		return Delivery{}, ErrLive
	}
	from, err := Watermark(ctx, db, recipient)
	if err != nil {
		return Delivery{}, err
	}
	var to int64
	if err := db.QueryRowContext(ctx, `SELECT last_revision FROM transaction_revision_state WHERE singleton = 1`).Scan(&to); err != nil {
		return Delivery{}, fmt.Errorf("outbox: read the last change revision: %w", err)
	}
	if to <= from {
		return Delivery{}, ErrNoNewRows
	}
	d := Delivery{ID: wire.NewUUID(), Recipient: recipient, State: Building, CreatedAt: time.Unix(now.Unix(), 0).UTC(),
		FromRevision: from, ToRevision: to}
	if _, err := db.ExecContext(ctx, `INSERT INTO deliveries(delivery_id, recipient_id, state, created_at, batch_count,
        from_revision, to_revision) VALUES (?, ?, 'building', ?, 0, ?, ?)`,
		d.ID.Bytes(), recipient.Bytes(), d.CreatedAt.Unix(), from, to); err != nil {
		return Delivery{}, fmt.Errorf("outbox: begin a delivery: %w", err)
	}
	return d, nil
}

// MarkOpen records a building delivery's batches and opens it. The batches must be numbered 1 to
// N without a gap, with 1 <= N <= MaxBatches. Call it inside a transaction.
func MarkOpen(ctx context.Context, db DB, id wire.UUID, batches []Batch) error {
	if len(batches) == 0 || len(batches) > MaxBatches {
		return ErrBatches
	}
	for i, b := range batches {
		if b.Number != i+1 || b.RowCount < 0 || b.RowCount > MaxRows || b.Size <= 0 || b.LastRevision < b.FirstRevision {
			return ErrBatches
		}
	}
	if err := transition(ctx, db, id, Building, `state = 'open', batch_count = ?2`, len(batches)); err != nil {
		return err
	}
	for _, b := range batches {
		if _, err := db.ExecContext(ctx, `INSERT INTO batches(export_id, delivery_id, number, size, sha256, row_count,
            first_revision, last_revision) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			b.ExportID.Bytes(), id.Bytes(), b.Number, b.Size, b.SHA256[:], b.RowCount, b.FirstRevision, b.LastRevision); err != nil {
			return fmt.Errorf("outbox: record a batch: %w", err)
		}
	}
	return nil
}

// Discard deletes a building delivery, as a build that was killed left it. Its batches go with it.
func Discard(ctx context.Context, db DB, id wire.UUID) error {
	res, err := db.ExecContext(ctx, `DELETE FROM deliveries WHERE delivery_id = ? AND state = 'building'`, id.Bytes())
	if err != nil {
		return err
	}
	return oneRow(res)
}

// MarkVoid ends an open delivery as void: a reject, a revoke, its age, or missing or damaged files.
// A building delivery has no batches to void; Discard deletes it.
func MarkVoid(ctx context.Context, db DB, id wire.UUID, now time.Time) error {
	return transition(ctx, db, id, Open, `state = 'void', ended_at = max(created_at, ?2)`, now.Unix())
}

// Acknowledge applies the acknowledgement of batch number of an open delivery: the batch is marked,
// the phone's watermark moves to the batch's end, and the delivery is settled once its last batch
// is acknowledged. Batches are acknowledged in order; acknowledging one again changes nothing.
func Acknowledge(ctx context.Context, db DB, id wire.UUID, number int, now time.Time) error {
	d, err := Get(ctx, db, id)
	if err != nil {
		return err
	}
	var acked sql.NullInt64
	var last int64
	if err := db.QueryRowContext(ctx, `SELECT acked_at, last_revision FROM batches WHERE delivery_id = ? AND number = ?`,
		id.Bytes(), number).Scan(&acked, &last); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTransition
		}
		return err
	}
	if acked.Valid {
		return nil
	}
	if d.State != Open {
		return ErrTransition
	}
	var before int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM batches WHERE delivery_id = ? AND number < ? AND acked_at IS NULL`,
		id.Bytes(), number).Scan(&before); err != nil {
		return err
	}
	if before > 0 {
		return ErrTransition
	}
	at := max(now.Unix(), d.CreatedAt.Unix())
	if _, err := db.ExecContext(ctx, `UPDATE batches SET acked_at = ? WHERE delivery_id = ? AND number = ?`,
		at, id.Bytes(), number); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `UPDATE pairing_outbox SET watermark = max(watermark, ?) WHERE recipient_id = ?`,
		last, d.Recipient.Bytes()); err != nil {
		return err
	}
	set := `last_ack_at = ?2`
	if number == d.BatchCount {
		set = `last_ack_at = ?2, state = 'settled', ended_at = ?2`
	}
	return transition(ctx, db, id, Open, set, at)
}

// ExpireOpen voids every open delivery whose last applied acknowledgement, or creation if none,
// is VoidAfter or more before now. It returns the deliveries it voided.
func ExpireOpen(ctx context.Context, db DB, now time.Time) ([]wire.UUID, error) {
	rows, err := db.QueryContext(ctx, `SELECT delivery_id FROM deliveries
        WHERE state = 'open' AND coalesce(last_ack_at, created_at) <= ?`, now.Add(-VoidAfter).Unix())
	if err != nil {
		return nil, err
	}
	var ids []wire.UUID
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if len(b) != 16 {
			_ = rows.Close()
			return nil, errors.New("outbox: a stored delivery id is not 16 bytes")
		}
		ids = append(ids, wire.UUID(b))
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, id := range ids {
		if err := MarkVoid(ctx, db, id, now); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// Batches returns a delivery's batches in order.
func Batches(ctx context.Context, db DB, id wire.UUID) ([]Batch, error) {
	rows, err := db.QueryContext(ctx, `SELECT export_id, number, size, sha256, row_count, first_revision,
        last_revision, acked_at FROM batches WHERE delivery_id = ? ORDER BY number`, id.Bytes())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Batch
	for rows.Next() {
		var b Batch
		var exportID, sum []byte
		var acked sql.NullInt64
		if err := rows.Scan(&exportID, &b.Number, &b.Size, &sum, &b.RowCount, &b.FirstRevision, &b.LastRevision, &acked); err != nil {
			return nil, err
		}
		if len(exportID) != 16 || len(sum) != 32 {
			return nil, errors.New("outbox: a stored batch is not valid")
		}
		b.ExportID, b.SHA256 = wire.UUID(exportID), [32]byte(sum)
		if acked.Valid {
			b.AckedAt = time.Unix(acked.Int64, 0).UTC()
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// transition updates one delivery that is in state from; ?1 is the delivery id.
func transition(ctx context.Context, db DB, id wire.UUID, from State, set string, args ...any) error {
	res, err := db.ExecContext(ctx, `UPDATE deliveries SET `+set+` WHERE delivery_id = ?1 AND state = '`+string(from)+`'`,
		append([]any{id.Bytes()}, args...)...)
	if err != nil {
		return err
	}
	return oneRow(res)
}

func oneRow(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrTransition
	}
	return nil
}
