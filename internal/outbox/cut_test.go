package outbox

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/metrics"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// cutDB is a database with one bank account, rows added in change order, and a paired phone.
type cutDB struct {
	t         *testing.T
	db        *sql.DB
	account   [16]byte
	recipient wire.UUID
	next      int64
}

func newCutDB(t *testing.T) *cutDB {
	t.Helper()
	c := &cutDB{t: t, db: openDB(t)}
	c.account = c.addAccount("Example current account")
	c.recipient = paired(t, c.db, 0)
	return c
}

func (c *cutDB) addAccount(name string) [16]byte {
	c.t.Helper()
	connection, account := wire.NewUUID(), wire.NewUUID()
	at := testNow.Unix()
	run(c.t, c.db, `INSERT INTO bank_connections(id, eb_session_id, aspsp_name, aspsp_country, valid_until,
        created_at, updated_at, provider, institution_id) VALUES (?, ?, 'Example bank', 'DE', ?, ?, ?, 'enable_banking', NULL)`,
		connection.Bytes(), "session-"+connection.String(), at+86400*90, at, at)
	run(c.t, c.db, `INSERT INTO bank_accounts(source_account_key, connection_id, eb_account_uid, name, currency,
        iban_masked, needs_review, created_at, updated_at) VALUES (?, ?, ?, ?, 'EUR', 'XX00 **** 0001', 0, ?, ?)`,
		account.Bytes(), connection.Bytes(), "uid-"+account.String(), name, at, at)
	return [16]byte(account)
}

// content is row i's content: amounts of one width, so that rows differ but are the same size.
func (c *cutDB) content(account [16]byte, i int, pad int) envelope.TransactionContent {
	var lines []string
	for pad > 0 {
		n := min(pad, envelope.MaxRemittanceLineLength)
		lines = append(lines, strings.Repeat("x", n))
		pad -= n
	}
	return envelope.TransactionContent{
		SourceAccountKey:      envelope.FormatUUID(account),
		BookingDate:           "2027-01-15",
		Amount:                fmt.Sprintf("%d.00", 100_000+i),
		Currency:              "EUR",
		CreditDebit:           "debit",
		Status:                "booked",
		RemittanceInformation: lines,
	}
}

// add stores n rows of account, each with pad characters of remittance text, last changed at
// changed; it returns their digests in change order.
func (c *cutDB) add(account [16]byte, n, pad int, changed time.Time) []string {
	c.t.Helper()
	ctx := context.Background()
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	digests := make([]string, 0, n)
	for range n {
		c.next++
		content := c.content(account, int(c.next), pad)
		digests = append(digests, c.insert(tx, content, c.next, changed))
	}
	if _, err := tx.ExecContext(ctx, `UPDATE transaction_revision_state SET last_revision = ?`, c.next); err != nil {
		c.t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		c.t.Fatal(err)
	}
	return digests
}

func (c *cutDB) insert(db DB, content envelope.TransactionContent, revision int64, changed time.Time) string {
	c.t.Helper()
	digest, err := content.Digest()
	if err != nil {
		c.t.Fatal(err)
	}
	remittance, err := json.Marshal(content.RemittanceInformation)
	if err != nil {
		c.t.Fatal(err)
	}
	if content.RemittanceInformation == nil {
		remittance = []byte("[]")
	}
	key, _ := envelope.ParseUUID(content.SourceAccountKey)
	at := changed.Unix()
	run(c.t, db, `INSERT INTO transactions(source_account_key, identity_kind, identity, entry_reference, booking_date,
        value_date, amount_text, currency, credit_debit, status, remittance_json, source_content_digest, first_seen_at,
        last_changed_at, fetched_at, change_revision) VALUES (?, 'content', ?, ?, ?, ?, ?, ?, ?, 'booked', ?, ?, ?, ?, ?, ?)`,
		key[:], fmt.Sprintf("row-%d", revision), content.EntryReference, content.BookingDate, content.ValueDate,
		content.Amount, content.Currency, content.CreditDebit, string(remittance), digest, at, at, at, revision)
	return digest
}

// acknowledged sets the phone's watermark as if it had acknowledged every row so far.
func (c *cutDB) acknowledged() {
	run(c.t, c.db, `UPDATE pairing_outbox SET watermark = ? WHERE recipient_id = ?`, c.next, c.recipient.Bytes())
}

const testVersion = "1.0.0"

type cutBatch struct {
	CutBatch
	digests []string
}

// cut begins a delivery and cuts it with the limits given.
func (c *cutDB) cut(limits Limits) ([]cutBatch, CutResult, error) {
	c.t.Helper()
	ctx := context.Background()
	d, err := Begin(ctx, c.db, c.recipient, testNow)
	if err != nil {
		return nil, CutResult{}, err
	}
	defer func() { _ = Discard(ctx, c.db, d.ID) }()
	var out []cutBatch
	result, err := Cut(ctx, c.db, d, CutOptions{Now: testNow, Limits: limits, BridgeVersion: testVersion}, func(b CutBatch) error {
		var payload struct {
			Transactions []struct {
				Digest string `json:"source_content_digest"`
			} `json:"transactions"`
		}
		if err := json.Unmarshal(b.Payload, &payload); err != nil {
			return err
		}
		got := cutBatch{CutBatch: b}
		for _, t := range payload.Transactions {
			got.digests = append(got.digests, t.Digest)
		}
		got.Payload = nil
		got.Overlap = b.Overlap
		if len(b.Payload) > limits.Bytes {
			return fmt.Errorf("batch %d is %d bytes", b.Number, len(b.Payload))
		}
		out = append(out, got)
		return nil
	})
	return out, result, err
}

// checkContiguous checks that the batches are numbered 1 to N, each starts one past the end of the
// one before, the last ends at to, and no row is carried twice except as overlap. Rows with one of
// the digests given may repeat: equal rows share a digest, and context rows are sent again.
func checkContiguous(t *testing.T, batches []cutBatch, from, to int64, repeat ...string) {
	t.Helper()
	seen := map[string]int{}
	next := from + 1
	for i, b := range batches {
		if b.Number != i+1 || b.FirstRevision != next || b.LastRevision < b.FirstRevision {
			t.Fatalf("batch %d: number %d, revisions %d..%d, want first %d", i+1, b.Number, b.FirstRevision,
				b.LastRevision, next)
		}
		if b.RowCount != len(b.digests) {
			t.Fatalf("batch %d: row count %d, %d in the payload", b.Number, b.RowCount, len(b.digests))
		}
		if i > 0 && b.Overlap != 0 {
			t.Fatalf("batch %d carries %d overlap rows", b.Number, b.Overlap)
		}
		for j, d := range b.digests {
			if j < b.Overlap || slices.Contains(repeat, d) {
				continue
			}
			if at, twice := seen[d]; twice {
				t.Fatalf("a row is in batch %d and batch %d", at, b.Number)
			}
			seen[d] = b.Number
		}
		next = b.LastRevision + 1
	}
	if len(batches) > 0 && batches[len(batches)-1].LastRevision != to {
		t.Fatalf("the last batch ends at %d, want %d", batches[len(batches)-1].LastRevision, to)
	}
}

func TestCutRowCapAtItsEdge(t *testing.T) {
	c := newCutDB(t)
	c.add(c.account, MaxRows, 0, testNow)
	batches, result, err := c.cut(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 1 || batches[0].RowCount != MaxRows || result.Rows != MaxRows || result.Remaining {
		t.Fatalf("%d rows: %d batches, %v", MaxRows, len(batches), result)
	}
	checkContiguous(t, batches, 0, MaxRows)

	c.add(c.account, 1, 0, testNow)
	batches, result, err = c.cut(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 2 || batches[0].RowCount != MaxRows || batches[1].RowCount != 1 || result.Rows != MaxRows+1 {
		t.Fatalf("%d rows: %d batches, %v", MaxRows+1, len(batches), result)
	}
	checkContiguous(t, batches, 0, MaxRows+1)
}

// heapPeak samples the heap until stop is called and returns the highest value seen.
func heapPeak() (stop func() uint64) {
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	var peak atomic.Uint64
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			metrics.Read(sample)
			if v := sample[0].Value.Uint64(); v > peak.Load() {
				peak.Store(v)
			}
			select {
			case <-done:
				return
			case <-ticker.C:
			}
		}
	}()
	return func() uint64 {
		close(done)
		<-finished
		return peak.Load()
	}
}

func TestCutByteCapAtItsEdge(t *testing.T) {
	// Rows of 19 KB of text; the last row's text is sized so the payload has exactly the size wanted.
	const pad = 19 * envelope.MaxRemittanceLineLength
	c := newCutDB(t)
	one := Limits{Bytes: 1 << 30, Rows: MaxRows, Batches: MaxBatches, Overlap: MaxOverlap, Context: MaxContext, Accounts: 64}
	size := func() int {
		t.Helper()
		var n int
		d, err := Begin(context.Background(), c.db, c.recipient, testNow)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = Discard(context.Background(), c.db, d.ID) }()
		if _, err := Cut(context.Background(), c.db, d, CutOptions{Now: testNow, Limits: one}, func(b CutBatch) error {
			n += len(b.Payload)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	c.add(c.account, 1, pad, testNow)
	first := size()
	c.add(c.account, 1, pad, testNow)
	perRow := size() - first
	c.add(c.account, (MaxPayload-first-300)/perRow-1, pad, testNow)
	padded := 0
	padRow := func(extra int) {
		t.Helper()
		padded = extra
		run(t, c.db, `DELETE FROM transactions WHERE change_revision = ?`, c.next+1)
		c.insert(c.db, c.content(c.account, int(c.next+1), extra), c.next+1, testNow)
		run(t, c.db, `UPDATE transaction_revision_state SET last_revision = ?`, c.next+1)
	}
	sizeTo := func(want int) {
		t.Helper()
		padRow(100)
		for range 4 {
			padRow(padded + want - size())
		}
		if got := size(); got != want {
			t.Fatalf("the padded payload is %d bytes, want %d", got, want)
		}
	}
	sizeTo(MaxPayload)
	rows := int(c.next + 1)

	stop := heapPeak()
	batches, result, err := c.cut(DefaultLimits)
	peak := stop()
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 1 || batches[0].RowCount != rows || result.Remaining {
		t.Fatalf("a payload of exactly %d bytes: %d batches, %v", MaxPayload, len(batches), result)
	}
	t.Logf("cutting one full batch (%d rows, %d bytes): heap peak %d MiB", rows, MaxPayload, peak>>20)
	if peak >= 300<<20 {
		t.Fatalf("heap peak %d MiB", peak>>20)
	}

	// One byte more: the padded row goes to a batch of its own.
	sizeTo(MaxPayload + 1)
	batches, _, err = c.cut(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 2 || batches[0].RowCount != rows-1 || batches[1].RowCount != 1 {
		t.Fatalf("one byte over: %d batches", len(batches))
	}
	checkContiguous(t, batches, 0, int64(rows))
}

func TestCutOverlapOnlyInBatchOne(t *testing.T) {
	c := newCutDB(t)
	old := c.add(c.account, 10, 0, testNow.Add(-OverlapWindow-time.Hour))
	recent := c.add(c.account, 20, 0, testNow.Add(-time.Hour))
	c.acknowledged()
	fresh := c.add(c.account, 30, 0, testNow)
	limits := Limits{Bytes: MaxPayload, Rows: 25, Batches: MaxBatches, Overlap: MaxOverlap, Context: MaxContext, Accounts: 64}
	batches, result, err := c.cut(limits)
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 2 || batches[0].Overlap != 20 || batches[0].RowCount != 25 || batches[1].RowCount != 25 ||
		result.Rows != 30 || result.Overlap != 20 {
		t.Fatalf("%d batches, %v", len(batches), result)
	}
	if strings.Join(batches[0].digests[:20], ",") != strings.Join(recent, ",") {
		t.Fatal("batch 1's overlap is not the rows changed in the window, in change order")
	}
	for _, d := range old {
		for _, b := range batches {
			for _, got := range b.digests {
				if got == d {
					t.Fatal("a row changed before the window was sent as overlap")
				}
			}
		}
	}
	checkContiguous(t, batches, 30, 60)
	if batches[1].digests[24] != fresh[29] {
		t.Fatal("the last new row is not last")
	}

	// The cap keeps the most recently changed.
	limits.Overlap = 15
	batches, _, err = c.cut(limits)
	if err != nil {
		t.Fatal(err)
	}
	if batches[0].Overlap != 15 || strings.Join(batches[0].digests[:15], ",") != strings.Join(recent[5:], ",") {
		t.Fatalf("capped overlap: %d rows", batches[0].Overlap)
	}

	// Control: a phone that has acknowledged nothing gets no overlap.
	c2 := newCutDB(t)
	c2.add(c2.account, 30, 0, testNow.Add(-time.Hour))
	batches, _, err = c2.cut(limits)
	if err != nil || batches[0].Overlap != 0 {
		t.Fatalf("a first delivery carried overlap: %v", err)
	}
}

func TestCutOverlapDefaultCap(t *testing.T) {
	c := newCutDB(t)
	recent := c.add(c.account, MaxOverlap+200, 0, testNow.Add(-time.Hour))
	c.acknowledged()
	c.add(c.account, MaxRows, 0, testNow)
	batches, result, err := c.cut(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 2 || batches[0].Overlap != MaxOverlap || batches[0].RowCount != MaxRows ||
		batches[1].RowCount != MaxOverlap || result.Rows != MaxRows {
		t.Fatalf("%d batches, %v", len(batches), result)
	}
	if strings.Join(batches[0].digests[:MaxOverlap], ",") != strings.Join(recent[200:], ",") {
		t.Fatal("the overlap is not the most recently changed rows")
	}
	checkContiguous(t, batches, int64(MaxOverlap+200), int64(MaxOverlap+200+MaxRows))
}

func TestCutOverlapNeverDisplacesANewRow(t *testing.T) {
	c := newCutDB(t)
	c.add(c.account, 5, 0, testNow.Add(-time.Hour))
	c.acknowledged()
	c.add(c.account, 3, 0, testNow)
	// Batch 1 holds five rows: the overlap would fill it, so it goes.
	limits := Limits{Bytes: MaxPayload, Rows: 5, Batches: MaxBatches, Overlap: MaxOverlap, Context: MaxContext, Accounts: 64}
	batches, result, err := c.cut(limits)
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 1 || batches[0].Overlap != 0 || result.Rows != 3 {
		t.Fatalf("%d batches, %v", len(batches), result)
	}
	// Control: with room for one new row, the overlap stays.
	limits.Rows = 6
	batches, _, err = c.cut(limits)
	if err != nil || batches[0].Overlap != 5 || len(batches) != 2 {
		t.Fatalf("with room: %v, %d batches", err, len(batches))
	}
}

func TestCutBatchCap(t *testing.T) {
	c := newCutDB(t)
	c.add(c.account, 7, 0, testNow)
	limits := Limits{Bytes: MaxPayload, Rows: 2, Batches: 3, Overlap: MaxOverlap, Context: MaxContext, Accounts: 64}
	batches, result, err := c.cut(limits)
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 3 || !result.Remaining || result.Through != 6 || result.Rows != 6 {
		t.Fatalf("%d batches, %v, through %d", len(batches), result, result.Through)
	}
	checkContiguous(t, batches, 0, 6)
	// Control: one batch more, nothing remains.
	limits.Batches = 4
	batches, result, err = c.cut(limits)
	if err != nil || len(batches) != 4 || result.Remaining || result.Through != 7 {
		t.Fatalf("with room: %v, %d batches, %v", err, len(batches), result)
	}
}

func TestCutLeavesOutWhatARejectNamed(t *testing.T) {
	c := newCutDB(t)
	other := c.addAccount("Example savings account")
	mine := c.add(c.account, 3, 0, testNow)
	c.add(other, 2, 0, testNow)
	batches, _, err := c.cut(DefaultLimits)
	if err != nil || len(batches) != 1 || batches[0].RowCount != 5 {
		t.Fatalf("control: %v, %d batches", err, len(batches))
	}

	named, err := hex.DecodeString(mine[1])
	if err != nil {
		t.Fatal(err)
	}
	run(t, c.db, `INSERT INTO left_out_rows(source_content_digest, reason, bridge_version, app_version, left_out_at)
        VALUES (?, 'test', '1.0.0', '1.0.0', 0)`, named)
	run(t, c.db, `INSERT INTO left_out_accounts(source_account_key, reason, bridge_version, app_version,
        after_revision, left_out_at) VALUES (?, 'test', '1.0.0', '1.0.0', 0, 0)`, other[:])
	batches, result, err := c.cut(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 1 || strings.Join(batches[0].digests, ",") != mine[0]+","+mine[2] {
		t.Fatalf("left out: %d batches", len(batches))
	}
	// The left-out rows after the last row sent do not hold the watermark back.
	if result.Through != 5 {
		t.Fatalf("through %d, want 5", result.Through)
	}

	// New rows that are all left out make no delivery.
	run(t, c.db, `UPDATE pairing_outbox SET watermark = 3`)
	if _, _, err := c.cut(DefaultLimits); !errors.Is(err, ErrNoNewRows) {
		t.Fatalf("only left-out rows: %v", err)
	}
}

func TestCutWithholdsARowWithAnImpossibleDate(t *testing.T) {
	c := newCutDB(t)
	c.add(c.account, 2, 0, testNow)
	run(t, c.db, `UPDATE transactions SET booking_date = '2027-02-30' WHERE change_revision = 2`)
	batches, result, err := c.cut(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 1 || batches[0].RowCount != 1 || result.Through != 2 {
		t.Fatalf("%d batches, %v", len(batches), result)
	}
	run(t, c.db, `UPDATE pairing_outbox SET watermark = 1`)
	if _, _, err := c.cut(DefaultLimits); !errors.Is(err, ErrNoNewRows) {
		t.Fatalf("only a withheld row: %v", err)
	}
}
