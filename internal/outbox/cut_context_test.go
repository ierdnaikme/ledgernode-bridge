package outbox

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
)

// addContent stores one row with the content given as the next change and returns its digest. Rows
// stored before the phone's watermark changed long ago, so that they are not overlap rows too.
func (c *cutDB) addContent(content envelope.TransactionContent) string {
	c.t.Helper()
	c.next++
	changed := testNow
	if w, err := Watermark(context.Background(), c.db, c.recipient); err != nil || w == 0 {
		changed = testNow.Add(-30 * 24 * time.Hour)
	}
	digest := c.insert(c.db, content, c.next, changed)
	run(c.t, c.db, `UPDATE transaction_revision_state SET last_revision = ?`, c.next)
	return digest
}

// coffee is a row without a bank reference: equal coffees differ only in their text, which the
// context key leaves out.
func (c *cutDB) coffee(amount, text string) envelope.TransactionContent {
	content := c.content(c.account, 0, 0)
	content.Amount = amount
	content.RemittanceInformation = []string{text}
	return content
}

func ref(s string) *string { return &s }

func TestCutCarriesContextAcrossDeliveries(t *testing.T) {
	c := newCutDB(t)
	earlier := c.addContent(c.coffee("10.5", "coffee one"))
	otherAmount := c.addContent(c.coffee("10.51", "coffee two"))
	referenced := c.coffee("10.50", "coffee three")
	referenced.EntryReference = ref("REF-1")
	referencedEarlier := c.addContent(referenced)
	c.acknowledged()

	later := c.coffee("10.50", "coffee four")
	date := "2027-01-16"
	later.ValueDate = &date
	fresh := c.addContent(later)
	batches, result, err := c.cut(DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	// 10.5 equals 10.50, a value date and other text don't matter; 10.51 and a referenced row are
	// not context.
	if len(batches) != 1 || batches[0].Context != 1 || result.Context != 1 {
		t.Fatalf("%d batches, %v", len(batches), result)
	}
	got := batches[0].digests
	if !slices.Contains(got, earlier) || !slices.Contains(got, fresh) {
		t.Fatal("the new row came without its context")
	}
	if slices.Contains(got, otherAmount) || slices.Contains(got, referencedEarlier) {
		t.Fatal("a row with another amount or a bank reference was sent as context")
	}

	// A reference of white space only counts as none (the schema refuses an empty one): the new row
	// needs its context; a real reference needs none.
	for _, tc := range []struct {
		reference *string
		context   int
	}{{ref(" \t "), 1}, {ref("REF-2"), 0}} {
		c := newCutDB(t)
		c.addContent(c.coffee("10.5", "coffee one"))
		c.acknowledged()
		later := c.coffee("10.50", "coffee two")
		later.EntryReference = tc.reference
		c.addContent(later)
		batches, _, err := c.cut(DefaultLimits)
		if err != nil || batches[0].Context != tc.context {
			t.Fatalf("reference %q: %v, %d context rows, want %d", *tc.reference, err, batches[0].Context, tc.context)
		}
	}
}

func TestCutContextUsesItsIndex(t *testing.T) {
	c := newCutDB(t)
	rows, err := c.db.QueryContext(context.Background(), `EXPLAIN QUERY PLAN SELECT 1 FROM transactions t
        WHERE t.source_account_key = ? AND t.booking_date = ? AND t.credit_debit = ? AND t.currency = ?
          AND ltrim(CASE WHEN instr(t.amount_text, '.') > 0 THEN rtrim(rtrim(t.amount_text, '0'), '.') ELSE t.amount_text END, '0') = ?`,
		c.account[:], "2027-01-15", "debit", "EUR", "10.5")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	if !strings.Contains(strings.Join(plan, ";"), "transactions_context_idx") {
		t.Fatalf("the context query does not use its index: %v", plan)
	}
}

func TestCutContextCapPerBatch(t *testing.T) {
	c := newCutDB(t)
	for i := range 2 {
		c.addContent(c.coffee("3.00", fmt.Sprintf("tea %d", i)))
		c.addContent(c.coffee("4.00", fmt.Sprintf("cake %d", i)))
	}
	c.acknowledged()
	tea := c.addContent(c.coffee("3", "tea new"))
	cake := c.addContent(c.coffee("4", "cake new"))
	limits := DefaultLimits
	limits.Context = 3
	batches, result, err := c.cut(limits)
	if err != nil {
		t.Fatal(err)
	}
	// Each new row needs two context rows: both don't fit three, so the second starts batch 2.
	if len(batches) != 2 || batches[0].Context != 2 || batches[1].Context != 2 || result.Rows != 2 {
		t.Fatalf("%d batches, %v", len(batches), result)
	}
	if !slices.Contains(batches[0].digests, tea) || !slices.Contains(batches[1].digests, cake) {
		t.Fatal("the new rows are not in their batches")
	}
	checkContiguous(t, batches, 4, 6)

	// Control: with room for four, one batch.
	limits.Context = 4
	batches, _, err = c.cut(limits)
	if err != nil || len(batches) != 1 || batches[0].Context != 4 {
		t.Fatalf("with room: %v, %d batches", err, len(batches))
	}
}

func TestCutLeavesOutARowWhoseContextPassesTheCap(t *testing.T) {
	for _, earlier := range []int{MaxContext, MaxContext + 1} {
		c := newCutDB(t)
		for i := range earlier {
			c.addContent(c.coffee("2.50", fmt.Sprintf("coffee %d", i)))
		}
		c.acknowledged()
		named := c.addContent(c.coffee("2.5", "coffee new"))
		other := c.addContent(c.coffee("7.00", "a sandwich"))
		batches, result, err := c.cut(DefaultLimits)
		if err != nil {
			t.Fatal(err)
		}
		carried := slices.Contains(batches[0].digests, named)
		var leftOut int
		if err := c.db.QueryRowContext(context.Background(), `SELECT count(*) FROM left_out_rows
            WHERE lower(hex(source_content_digest)) = ? AND reason = ? AND bridge_version = ? AND app_version IS NULL`,
			named, ReasonContextCap, testVersion).Scan(&leftOut); err != nil {
			t.Fatal(err)
		}
		if earlier == MaxContext {
			// Control: a context of exactly the cap is sent with the row.
			if !carried || batches[0].Context != MaxContext || result.LeftOut != 0 || leftOut != 0 {
				t.Fatalf("%d earlier: carried %v, %v, %d left out", earlier, carried, result, leftOut)
			}
			continue
		}
		if carried || batches[0].Context != 0 || result.LeftOut != 1 || leftOut != 1 ||
			!slices.Contains(batches[0].digests, other) {
			t.Fatalf("%d earlier: carried %v, %v, %d left out", earlier, carried, result, leftOut)
		}
		// Left out of every later batch too, and never context: a row like it later comes without
		// it.
		again := c.addContent(c.coffee("2.500", "coffee newer"))
		batches, result, err = c.cut(DefaultLimits)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(batches[0].digests, named) || result.LeftOut != 1 || slices.Contains(batches[0].digests, again) {
			t.Fatalf("the next cut: %v", result)
		}
		// Only left-out rows new: no delivery.
		run(t, c.db, `UPDATE pairing_outbox SET watermark = ?`, c.next-1)
		run(t, c.db, `DELETE FROM transactions WHERE change_revision = ?`, c.next-2)
		if _, _, err := c.cut(DefaultLimits); !errors.Is(err, ErrNoNewRows) {
			t.Fatalf("only a left-out row: %v", err)
		}
	}
}
