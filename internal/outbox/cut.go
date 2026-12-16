package outbox

import (
	"context"
	"encoding/hex"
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
	// MaxContext is the most context rows in one batch, counted in its rows.
	MaxContext = 1_000
	// OverlapWindow is how recently a row the phone already has must have changed to be sent again
	// as overlap.
	OverlapWindow = 5 * 24 * time.Hour
	// ReasonContextCap is the reason recorded for a row left out because its context does not fit
	// a batch.
	ReasonContextCap = "context_cap"
)

var (
	// ErrRowTooLarge reports a row that does not fit a batch alone. The schema's caps on a row keep
	// it far below the payload limit, so this is a fault, not a state.
	ErrRowTooLarge = errors.New("outbox: a row does not fit a batch alone")
	// errSizeMismatch reports a payload whose length is not the one predicted.
	errSizeMismatch = errors.New("outbox: a payload's size is not the one predicted")
)

// Limits are the caps a cut keeps. DefaultLimits are the spec's; tests use smaller ones.
type Limits struct {
	Bytes    int
	Rows     int
	Batches  int
	Overlap  int
	Context  int
	Accounts int
}

// DefaultLimits are the limits of spec/outbox.md, section 2, and the payload's account cap.
var DefaultLimits = Limits{
	Bytes:    MaxPayload,
	Rows:     MaxRows,
	Batches:  MaxBatches,
	Overlap:  MaxOverlap,
	Context:  MaxContext,
	Accounts: envelope.MaxExportAccounts,
}

// CutOptions are what a cut needs besides the delivery.
type CutOptions struct {
	// Now is the batches' creation time.
	Now time.Time
	// Limits are the caps; the zero value means DefaultLimits.
	Limits Limits
	// BridgeVersion is recorded with the rows a cut leaves out.
	BridgeVersion string
}

// CutBatch is one batch as the cut made it: its row and its decrypted payload. Size and SHA256 are
// the sealed file's, so the writer sets them.
type CutBatch struct {
	Batch
	// Payload is the decrypted payload.
	Payload []byte
	// Overlap and Context count the overlap and context rows among the batch's rows.
	Overlap, Context int
}

// CutResult is what a cut did.
type CutResult struct {
	// Batches is the number of batches made.
	Batches int
	// Rows counts the new rows the batches carry; Overlap and Context the rows sent again.
	Rows, Overlap, Context int
	// LeftOut counts the rows this cut left out because their context does not fit a batch.
	LeftOut int
	// Through is the end of the last batch: the watermark once the phone has acknowledged them all.
	Through int64
	// Remaining reports new rows left for a later delivery, because the delivery reached its batch
	// limit.
	Remaining bool
}

// Cut cuts a building delivery's rows into batches and hands each to emit, in order. At most two
// batches are in memory: one is held until the next shows whether rows that may still be sent
// follow it.
//
// New rows come from the delivery's FromRevision on, in change order; a batch's revisions run from
// FirstRevision to LastRevision, both included, and the next batch starts one past it. Batch 1
// first carries the overlap rows, unless they would leave no room for a new row. A new row without
// a bank reference comes with its context, every earlier row with its context key, in the same
// batch; a row whose context passes the context cap, or does not fit an empty batch, is left out
// of every batch from then on. A batch ends at the first of its byte, row, context or account cap.
// The last batch ends at the delivery's ToRevision, so rows withheld or left out after the last row
// sent do not hold the watermark back. A delivery whose new rows are all withheld or left out gets
// no batch: ErrNoNewRows.
func Cut(ctx context.Context, db DB, d Delivery, opts CutOptions, emit func(CutBatch) error) (CutResult, error) {
	var result CutResult
	if d.State != Building {
		return result, ErrTransition
	}
	c := &cutter{ctx: ctx, db: db, d: d, opts: opts, limits: opts.Limits}
	if c.limits == (Limits{}) {
		c.limits = DefaultLimits
	}
	if err := c.load(); err != nil {
		return result, err
	}
	overlap, err := export.Overlap(ctx, db, d.FromRevision, opts.Now.Add(-OverlapWindow), c.limits.Overlap)
	if err != nil {
		return result, err
	}
	var pending *CutBatch
	send := func(b *CutBatch) error {
		if err := emit(*b); err != nil {
			return err
		}
		result.Batches = b.Number
		result.Through = b.LastRevision
		return nil
	}
	cursor, end := d.FromRevision, d.FromRevision
	for number := 1; cursor < d.ToRevision; {
		b, through, last, err := c.fill(overlap, cursor)
		if errors.Is(err, errDropOverlap) {
			overlap = nil
			continue
		}
		if err != nil {
			return result, err
		}
		overlap = nil
		result.LeftOut += b.leftOut
		cursor = through
		if b.fresh == 0 {
			if last {
				break
			}
			continue
		}
		if number > c.limits.Batches {
			result.Remaining = true
			break
		}
		batch, err := c.build(b, number, end+1, through)
		if err != nil {
			return result, err
		}
		if pending != nil {
			if err := send(pending); err != nil {
				return result, err
			}
		}
		result.Rows += b.fresh
		result.Overlap += b.overlap
		result.Context += b.context
		pending, end = &batch, through
		number++
		if last {
			break
		}
	}
	if pending == nil {
		return result, ErrNoNewRows
	}
	if !result.Remaining {
		pending.LastRevision = d.ToRevision
	}
	if err := send(pending); err != nil {
		return result, err
	}
	return result, nil
}

// errDropOverlap asks for batch 1 again without the overlap rows.
var errDropOverlap = errors.New("outbox: build batch 1 without the overlap")

type cutter struct {
	ctx    context.Context
	db     DB
	d      Delivery
	opts   CutOptions
	limits Limits

	includeBalances bool
	accounts        map[string]envelope.ExportAccount
	sizer           *export.Sizer
}

func (c *cutter) load() error {
	var err error
	if c.includeBalances, err = export.IncludeBalances(c.ctx, c.db); err != nil {
		return err
	}
	if c.accounts, err = export.Accounts(c.ctx, c.db, c.includeBalances); err != nil {
		return err
	}
	c.sizer, err = export.NewSizer(c.accounts, c.includeBalances)
	return err
}

// fill gathers one batch: the overlap rows given, then new rows after cursor with their context,
// until a cap is reached. through is the last new row it dealt with, sent or left out; last reports
// that no row after through is left to read.
func (c *cutter) fill(overlap []export.Row, cursor int64) (b *builder, through int64, last bool, err error) {
	b = &builder{sizer: c.sizer, limits: c.limits, listed: map[string]bool{}, has: map[int64]bool{}}
	for _, row := range overlap {
		ok, err := b.add(row, overlapRow)
		if err != nil {
			return nil, 0, false, err
		}
		if !ok {
			return nil, 0, false, errDropOverlap
		}
	}
	scan, err := export.Fresh(c.ctx, c.db, cursor, c.d.ToRevision, c.limits.Rows)
	if err != nil {
		return nil, 0, false, err
	}
	through = cursor
	for _, row := range scan.Rows {
		needed, err := export.Context(c.ctx, c.db, row, c.limits.Context)
		if err != nil {
			return nil, 0, false, err
		}
		if len(needed) <= c.limits.Context {
			ok, err := b.addWithContext(row, needed)
			if err != nil {
				return nil, 0, false, err
			}
			if ok {
				through = row.Revision
				continue
			}
			if b.fresh > 0 {
				return b, through, false, nil
			}
			if b.overlap > 0 {
				return nil, 0, false, errDropOverlap
			}
			if len(needed) == 0 {
				return nil, 0, false, ErrRowTooLarge
			}
		}
		// Its context passes the cap or does not fit an empty batch.
		if err := c.leaveOut(row); err != nil {
			return nil, 0, false, err
		}
		b.leftOut++
		through = row.Revision
	}
	return b, through, !scan.More, nil
}

// build makes a batch's payload and checks that its size is the one predicted.
func (c *cutter) build(b *builder, number int, first, last int64) (CutBatch, error) {
	id := wire.NewUUID()
	payload, err := export.Payload(id, c.opts.Now, c.accounts, b.list, c.includeBalances)
	if err != nil {
		return CutBatch{}, err
	}
	if len(payload) != b.size() {
		return CutBatch{}, fmt.Errorf("%w: %d, predicted %d", errSizeMismatch, len(payload), b.size())
	}
	return CutBatch{
		Batch: Batch{ExportID: id, Number: number, RowCount: len(b.list), FirstRevision: first,
			LastRevision: last},
		Payload: payload,
		Overlap: b.overlap,
		Context: b.context,
	}, nil
}

// leaveOut records a row as left out because its context does not fit a batch. The gate's
// rows_left_out, made from the database, then says so.
func (c *cutter) leaveOut(row export.Row) error {
	digest, err := hex.DecodeString(row.Stored)
	if err != nil || len(digest) != 32 {
		return errors.New("outbox: a stored digest is not 32 bytes of hex")
	}
	if _, err := c.db.ExecContext(c.ctx, `INSERT OR IGNORE INTO left_out_rows(source_content_digest, reason,
        bridge_version, app_version, left_out_at) VALUES (?, ?, ?, NULL, ?)`,
		digest, ReasonContextCap, c.opts.BridgeVersion, c.opts.Now.Unix()); err != nil {
		return fmt.Errorf("outbox: leave a row out: %w", err)
	}
	return nil
}

type rowKind int

const (
	freshRow rowKind = iota
	overlapRow
	contextRow
)

// builder gathers one batch's rows and predicts the exact size of its payload.
type builder struct {
	sizer  *export.Sizer
	limits Limits
	list   []export.Row
	has    map[int64]bool
	listed map[string]bool

	rowBytes, accountBytes        int
	rows, fresh, overlap, context int
	leftOut                       int
}

func (b *builder) size() int {
	return b.sizer.Size(b.rowBytes, b.rows, b.accountBytes, len(b.listed))
}

// addWithContext adds a new row and those of its context rows the batch does not hold yet: all of
// them, or none.
func (b *builder) addWithContext(row export.Row, context []export.Row) (bool, error) {
	var missing []export.Row
	for _, c := range context {
		if !b.has[c.Revision] {
			missing = append(missing, c)
		}
	}
	if b.context+len(missing) > b.limits.Context {
		return false, nil
	}
	saved := *b
	var newAccounts []string
	for i, r := range append(missing, row) {
		kind := contextRow
		if i == len(missing) {
			kind = freshRow
		}
		key := r.Transaction.Content.SourceAccountKey
		wasListed := b.listed[key]
		ok, err := b.add(r, kind)
		if err != nil {
			return false, err
		}
		if !ok {
			// Undo: the maps are shared with the saved copy, so take back what was added.
			for _, added := range b.list[len(saved.list):] {
				delete(b.has, added.Revision)
			}
			for _, k := range newAccounts {
				delete(b.listed, k)
			}
			*b = saved
			return false, nil
		}
		if !wasListed {
			newAccounts = append(newAccounts, key)
		}
	}
	return true, nil
}

// add adds one row if it fits.
func (b *builder) add(row export.Row, kind rowKind) (bool, error) {
	n, err := b.sizer.Row(row)
	if err != nil {
		return false, err
	}
	extra, key := 0, row.Transaction.Content.SourceAccountKey
	accounts := len(b.listed)
	if !b.listed[key] {
		if accounts == b.limits.Accounts {
			return false, nil
		}
		if extra, err = b.sizer.Account(key); err != nil {
			return false, err
		}
		accounts++
	}
	if b.rows == b.limits.Rows || b.sizer.Size(b.rowBytes+n, b.rows+1, b.accountBytes+extra, accounts) > b.limits.Bytes {
		return false, nil
	}
	b.rowBytes, b.rows, b.accountBytes = b.rowBytes+n, b.rows+1, b.accountBytes+extra
	b.listed[key] = true
	b.has[row.Revision] = true
	b.list = append(b.list, row)
	switch kind {
	case freshRow:
		b.fresh++
	case overlapRow:
		b.overlap++
	case contextRow:
		b.context++
	}
	return true, nil
}

// String names a cut's counts for a log line.
func (r CutResult) String() string {
	return fmt.Sprintf("batches=%d rows=%d overlap=%d context=%d left_out=%d remaining=%v",
		r.Batches, r.Rows, r.Overlap, r.Context, r.LeftOut, r.Remaining)
}
