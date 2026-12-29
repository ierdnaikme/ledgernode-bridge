package fetch

import (
	"context"
	"database/sql"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
)

func contentRow(identity, booking string, vanished bool) storedContentRow {
	return storedContentRow{identity: identity, bookingDate: booking, vanished: vanished}
}

func presentSet(identities ...string) map[string]struct{} {
	set := make(map[string]struct{}, len(identities))
	for _, identity := range identities {
		set[identity] = struct{}{}
	}

	return set
}

func identitiesOf(rows []storedContentRow) []string {
	identities := make([]string, 0, len(rows))
	for _, row := range rows {
		identities = append(identities, row.identity)
	}

	return identities
}

func TestDisappearedRowsRules(t *testing.T) {
	t.Parallel()
	const from, to = "2026-08-02", "2026-08-07"
	cases := []struct {
		name         string
		stored       []storedContentRow
		present      map[string]struct{}
		wantGone     []string
		wantInWindow int
		wantGuard    bool
	}{
		{
			name:         "a row missing from the response disappears",
			stored:       []storedContentRow{contentRow("a", "2026-08-05", false), contentRow("b", "2026-08-06", false)},
			present:      presentSet("b"),
			wantGone:     []string{"a"},
			wantInWindow: 2,
		},
		{
			name:         "a row the response carries stays",
			stored:       []storedContentRow{contentRow("a", "2026-08-05", false)},
			present:      presentSet("a"),
			wantInWindow: 1,
		},
		{
			name:         "rows outside the window are ignored and not counted",
			stored:       []storedContentRow{contentRow("old", "2026-07-30", false), contentRow("late", "2026-08-08", false)},
			present:      presentSet(),
			wantInWindow: 0,
		},
		{
			name:         "the window bounds are inclusive",
			stored:       []storedContentRow{contentRow("first", from, false), contentRow("last", to, false)},
			present:      presentSet(),
			wantGone:     []string{"first", "last"},
			wantInWindow: 2,
		},
		{
			name:         "an already marked row is not marked again but still counts",
			stored:       []storedContentRow{contentRow("a", "2026-08-05", true), contentRow("b", "2026-08-06", false)},
			present:      presentSet("b"),
			wantInWindow: 2,
		},
		{
			name: "order is booking date then identity",
			stored: []storedContentRow{
				contentRow("z", "2026-08-03", false), contentRow("b", "2026-08-04", false),
				contentRow("a", "2026-08-04", false),
			},
			present:      presentSet(),
			wantGone:     []string{"z", "a", "b"},
			wantInWindow: 3,
		},
	}
	for _, c := range cases {
		got := disappearedRows(c.stored, c.present, from, to).guarded(nil)
		if gone := identitiesOf(got.disappeared); !reflect.DeepEqual(gone, append([]string{}, c.wantGone...)) &&
			(len(gone) != 0 || len(c.wantGone) != 0) {
			t.Errorf("%s: disappeared = %v, want %v", c.name, gone, c.wantGone)
		}
		if got.inWindow != c.wantInWindow || got.guardTripped != c.wantGuard {
			t.Errorf("%s: inWindow %d guard %v, want %d %v", c.name, got.inWindow, got.guardTripped, c.wantInWindow, c.wantGuard)
		}
	}
}

func TestVanishGuardBoundaries(t *testing.T) {
	t.Parallel()
	cases := []struct {
		disappearing, inWindow int
		want                   bool
	}{
		{3, 3, false},   // always plausible up to three
		{3, 100, false}, // floor
		{4, 10, false},  // not more than half
		{5, 10, false},  // exactly half
		{6, 10, true},   // more than half and more than three
		{4, 7, true},
		{4, 4, true},
		{0, 0, false},
		{10, 100, false},
	}
	for _, c := range cases {
		if got := vanishGuardTrips(c.disappearing, c.inWindow); got != c.want {
			t.Errorf("vanishGuardTrips(%d, %d) = %v, want %v", c.disappearing, c.inWindow, got, c.want)
		}
	}
}

func TestGuardedResponseMarksNothing(t *testing.T) {
	t.Parallel()
	stored := []storedContentRow{
		contentRow("a", "2026-08-03", false), contentRow("b", "2026-08-04", false),
		contentRow("c", "2026-08-05", false), contentRow("d", "2026-08-06", false),
		contentRow("e", "2026-08-06", false),
	}
	assessment := disappearedRows(stored, presentSet(), "2026-08-02", "2026-08-07")
	if got := assessment.guarded(nil); !got.guardTripped || len(got.disappeared) != 0 || got.inWindow != 5 {
		t.Fatalf("assessment = %+v", got)
	}
	// One explained row leaves four of five without a final version: still too many.
	if got := assessment.guarded(presentSet("a")); !got.guardTripped || len(got.disappeared) != 0 {
		t.Fatalf("one explained: assessment = %+v", got)
	}
	// Two leave three, which is always plausible. The explained rows are still marked.
	if got := assessment.guarded(presentSet("a", "b")); got.guardTripped || len(got.disappeared) != 5 {
		t.Fatalf("two explained: assessment = %+v", got)
	}
}

// contentTransaction is a reference-less booked row, so the connector stores it by content.
func contentTransaction(amount, booking string) eb.Transaction {
	transaction := bookedTransaction("", amount)
	transaction.BookingDate = booking

	return transaction
}

type vanishState struct {
	VanishedAt sql.NullInt64
}

func vanishedAt(t testing.TB, harness *fetchTest, key [16]byte) map[string]vanishState {
	t.Helper()
	rows, err := harness.database.QueryContext(context.Background(),
		"SELECT identity_kind, amount_text, vanished_at FROM transactions WHERE source_account_key = ?", key[:])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	states := map[string]vanishState{}
	for rows.Next() {
		var kind, amount string
		var state vanishState
		if err := rows.Scan(&kind, &amount, &state.VanishedAt); err != nil {
			t.Fatal(err)
		}
		states[kind+":"+amount] = state
	}

	return states
}

func fetchAgain(t testing.TB, harness *fetchTest, hours int) Result {
	t.Helper()
	harness.now = harness.now.Add(time.Duration(hours) * time.Hour)
	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}

	return result
}

func TestFetchMarksAMissingContentRowAndClearsItWhenItReturns(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	harness.source.transactions["uid-1"] = []eb.Transaction{
		contentTransaction("19.49", "2026-08-05"),
		contentTransaction("7.00", "2026-08-06"),
		bookedTransaction("REF-1", "5.00"),
	}
	if first, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil ||
		first.Inserted != 3 || first.VanishedRows != 0 {
		t.Fatalf("first = %+v, %v", first, err)
	}

	// The provisional row (19.49) and the referenced row both leave the response.
	harness.source.transactions["uid-1"] = []eb.Transaction{contentTransaction("7.00", "2026-08-06")}
	second := fetchAgain(t, harness, 7)
	if second.VanishedRows != 1 || second.VanishGuardTrips != 0 {
		t.Fatalf("second = %+v", second)
	}
	states := vanishedAt(t, harness, key)
	if !states["content:19.49"].VanishedAt.Valid || states["content:19.49"].VanishedAt.Int64 != harness.now.Unix() {
		t.Fatalf("the missing content row was not marked: %+v", states)
	}
	if states["content:7.00"].VanishedAt.Valid || states["reference:5.00"].VanishedAt.Valid {
		t.Fatalf("a present or referenced row was marked: %+v", states)
	}

	// A further response that still lacks it does not mark it again or count it again.
	third := fetchAgain(t, harness, 1)
	if third.VanishedRows != 0 {
		t.Fatalf("third = %+v", third)
	}
	if again := vanishedAt(t, harness, key); again["content:19.49"] != states["content:19.49"] {
		t.Fatalf("the mark moved: %+v", again)
	}

	// Returned again, it is cleared and not re-dated or re-versioned.
	harness.source.transactions["uid-1"] = []eb.Transaction{
		contentTransaction("19.49", "2026-08-05"), contentTransaction("7.00", "2026-08-06"),
	}
	fourth := fetchAgain(t, harness, 1)
	if fourth.Unchanged != 2 || fourth.VanishedRows != 0 {
		t.Fatalf("fourth = %+v", fourth)
	}
	if cleared := vanishedAt(t, harness, key); cleared["content:19.49"].VanishedAt.Valid {
		t.Fatalf("a returned row stayed marked: %+v", cleared)
	}
}

func TestFetchIgnoresRowsOutsideTheWindow(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	harness.source.transactions["uid-1"] = []eb.Transaction{
		contentTransaction("1.00", "2026-07-01"), contentTransaction("2.00", "2026-08-06"),
	}
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}

	// The next window starts at 2026-08-02, so the July row cannot be judged absent.
	harness.source.transactions["uid-1"] = []eb.Transaction{contentTransaction("2.00", "2026-08-06")}
	result := fetchAgain(t, harness, 7)
	if result.VanishedRows != 0 {
		t.Fatalf("result = %+v", result)
	}
	if states := vanishedAt(t, harness, key); states["content:1.00"].VanishedAt.Valid {
		t.Fatalf("an out-of-window row was marked: %+v", states)
	}
}

func TestFetchGuardTripsOnAMostlyEmptyResponse(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	var rows []eb.Transaction
	for index := 1; index <= 6; index++ {
		rows = append(rows, contentTransaction(fmt.Sprintf("%d.00", index), "2026-08-05"))
	}
	harness.source.transactions["uid-1"] = rows
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}

	harness.source.transactions["uid-1"] = nil
	result := fetchAgain(t, harness, 7)
	if result.VanishedRows != 0 || result.VanishGuardTrips != 1 {
		t.Fatalf("result = %+v", result)
	}
	for identity, state := range vanishedAt(t, harness, key) {
		if state.VanishedAt.Valid {
			t.Errorf("%s was marked although the guard tripped", identity)
		}
	}
	var trips, last int
	if err := harness.database.QueryRowContext(context.Background(), `
		SELECT a.vanish_guard_trips, c.last_fetch_vanish_guard
		FROM fetch_attempts a JOIN bank_connections c ON c.id = a.connection_id
		ORDER BY a.id DESC LIMIT 1`).Scan(&trips, &last); err != nil || trips != 1 || last != 1 {
		t.Fatalf("recorded guard trips = %d, %d, %v", trips, last, err)
	}

	// Three rows missing out of six is plausible and is marked.
	harness.source.transactions["uid-1"] = rows[3:]
	partial := fetchAgain(t, harness, 1)
	if partial.VanishedRows != 3 || partial.VanishGuardTrips != 0 {
		t.Fatalf("partial = %+v", partial)
	}
	var recorded int
	if err := harness.database.QueryRowContext(context.Background(),
		"SELECT vanished_rows FROM fetch_attempts ORDER BY id DESC LIMIT 1").Scan(&recorded); err != nil || recorded != 3 {
		t.Fatalf("recorded vanished rows = %d, %v", recorded, err)
	}
}
