package outbox

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
	"github.com/ierdnaikme/ledgernode-bridge/internal/export"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Limits of one batch and of a delivery's overlap (spec/outbox.md, section 2).
const (
	// MaxPayload is the most bytes of decrypted payload in one batch.
	MaxPayload = 8 << 20
	// MaxOverlap is the most overlap rows: rows the phone already has, sent again on purpose, only in
	// batch 1 and counted in its rows.
	MaxOverlap = 1_000
	// OverlapWindow is how recently a row the phone already has must have changed to be sent again
	// as overlap.
	OverlapWindow = 5 * 24 * time.Hour
)

// ErrRowTooLarge reports a row that does not fit a batch alone. The schema's caps on a row keep it
// far below the payload limit, so this is a fault, not a state.
var ErrRowTooLarge = errors.New("outbox: a row does not fit a batch alone")

// Limits are the caps a cut keeps. DefaultLimits are the spec's; tests use smaller ones.
type Limits struct {
	Bytes    int
	Rows     int
	Batches  int
	Overlap  int
	Accounts int
}

// DefaultLimits are the limits of spec/outbox.md, section 2, and the payload's account cap.
var DefaultLimits = Limits{
	Bytes:    MaxPayload,
	Rows:     MaxRows,
	Batches:  MaxBatches,
	Overlap:  MaxOverlap,
	Accounts: envelope.MaxExportAccounts,
}

// CutBatch is one batch as the cut made it: its row and its decrypted payload. Size and SHA256 are
// the sealed file's, so the writer sets them.
type CutBatch struct {
	Batch
	// Payload is the decrypted payload.
	Payload []byte
	// Overlap counts the overlap rows among the batch's rows.
	Overlap int
}

// CutResult is what a cut did.
type CutResult struct {
	// Batches is the number of batches made.
	Batches int
	// Rows counts the new rows the batches carry, Overlap the overlap rows.
	Rows, Overlap int
	// Through is the end of the last batch: the watermark once the phone has acknowledged them all.
	Through int64
	// Remaining reports new rows left for a later delivery, because the delivery reached its batch
	// limit.
	Remaining bool
}

// Cut cuts a building delivery's rows into batches and hands each to emit, in order, so that one
// batch at a time is in memory. Rows come from the delivery's FromRevision on, in change order;
// each batch starts where the one before ended. Batch 1 also carries, first, the overlap rows. A
// batch ends at the first of its byte, row or account cap. A batch's revisions run from FirstRevision
// to LastRevision, both included; the next batch's FirstRevision is one past it. The last batch ends at the delivery's
// ToRevision, so rows withheld or left out after the last row sent do not hold the watermark back.
// A delivery whose new rows are all withheld or left out gets no batch: ErrNoNewRows.
func Cut(ctx context.Context, db DB, d Delivery, now time.Time, limits Limits,
	emit func(CutBatch) error) (CutResult, error) {
	var result CutResult
	if d.State != Building {
		return result, ErrTransition
	}
	includeBalances, err := export.IncludeBalances(ctx, db)
	if err != nil {
		return result, err
	}
	accounts, err := export.Accounts(ctx, db, includeBalances)
	if err != nil {
		return result, err
	}
	sizer, err := export.NewSizer(accounts, includeBalances)
	if err != nil {
		return result, err
	}
	overlap, err := export.Overlap(ctx, db, d.FromRevision, now.Add(-OverlapWindow), limits.Overlap)
	if err != nil {
		return result, err
	}
	cursor := d.FromRevision
	for number := 1; cursor < d.ToRevision; {
		var carried []export.Row
		if number == 1 {
			carried = overlap
		}
		scan, err := export.Fresh(ctx, db, cursor, d.ToRevision, max(0, limits.Rows-len(carried)))
		if err != nil {
			return result, err
		}
		if len(scan.Rows) == 0 {
			// Only withheld or left-out rows remain.
			if number == 1 {
				return result, ErrNoNewRows
			}
			break
		}
		if number > limits.Batches {
			result.Remaining = true
			break
		}
		fresh, err := fit(sizer, limits, carried, scan.Rows)
		if err != nil {
			return result, err
		}
		if fresh == 0 {
			if len(carried) == 0 {
				return result, ErrRowTooLarge
			}
			// The overlap is redundant; it never takes the place of a new row.
			overlap = nil
			continue
		}
		rows := append(append(make([]export.Row, 0, len(carried)+fresh), carried...), scan.Rows[:fresh]...)
		id := wire.NewUUID()
		payload, err := export.Payload(id, now, accounts, rows, includeBalances)
		for err == nil && len(payload) > limits.Bytes && fresh > 1 {
			// The size was predicted exactly; this only guards against a prediction gone wrong.
			fresh--
			rows = rows[:len(carried)+fresh]
			payload, err = export.Payload(id, now, accounts, rows, includeBalances)
		}
		if err != nil {
			return result, err
		}
		if len(payload) > limits.Bytes {
			return result, ErrRowTooLarge
		}
		last := scan.Rows[fresh-1].Revision
		if fresh == len(scan.Rows) && !scan.More {
			last = d.ToRevision
		}
		batch := CutBatch{
			Batch: Batch{ExportID: id, Number: number, RowCount: len(rows),
				FirstRevision: cursor + 1, LastRevision: last},
			Payload: payload,
			Overlap: len(carried),
		}
		if err := emit(batch); err != nil {
			return result, err
		}
		result.Batches, result.Rows, result.Overlap = number, result.Rows+fresh, result.Overlap+len(carried)
		result.Through, cursor = last, last
		number++
	}
	return result, nil
}

// fit returns how many of the fresh rows fit one batch after the carried ones, by the exact size
// the payload will have.
func fit(sizer *export.Sizer, limits Limits, carried, fresh []export.Row) (int, error) {
	rowBytes, rowCount, accountBytes := 0, 0, 0
	listed := map[string]bool{}
	add := func(row export.Row) (bool, error) {
		n, err := sizer.Row(row)
		if err != nil {
			return false, err
		}
		extra, key := 0, row.Transaction.Content.SourceAccountKey
		if !listed[key] {
			if len(listed) == limits.Accounts {
				return false, nil
			}
			if extra, err = sizer.Account(key); err != nil {
				return false, err
			}
		}
		if rowCount == limits.Rows || sizer.Size(rowBytes+n, rowCount+1, accountBytes+extra, len(listed)+btoi(extra > 0)) > limits.Bytes {
			return false, nil
		}
		rowBytes, rowCount, accountBytes = rowBytes+n, rowCount+1, accountBytes+extra
		listed[key] = true
		return true, nil
	}
	for _, row := range carried {
		ok, err := add(row)
		if err != nil || !ok {
			return 0, err
		}
	}
	for i, row := range fresh {
		ok, err := add(row)
		if err != nil {
			return 0, err
		}
		if !ok {
			return i, nil
		}
	}
	return len(fresh), nil
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// String names a cut's counts for a log line.
func (r CutResult) String() string {
	return fmt.Sprintf("batches=%d rows=%d overlap=%d remaining=%v", r.Batches, r.Rows, r.Overlap, r.Remaining)
}
