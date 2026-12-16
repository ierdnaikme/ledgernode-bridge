package fetch

import (
	"math/rand"
	"reflect"
	"testing"
)

// The fixture is shaped like a card payment a bank first books provisionally and later replaces,
// with made-up values: the provisional row has no reference, the final row is booked two days later,
// and both carry the same purchase date.
func provisionalRow(identity, booking string) linkRow {
	return linkRow{
		identity: identity, bookingDate: booking, amount: "23.50", creditDebit: "debit",
		currency: "EUR", matchDate: "2026-08-03",
	}
}

func finalRow(identity, booking string) linkRow {
	return provisionalRow(identity, booking)
}

func modified(row linkRow, change func(*linkRow)) linkRow {
	change(&row)

	return row
}

func TestLinkReplacements(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		gone, new []linkRow
		want      []replacementPair
	}{
		{
			name: "a provisional row and its final version link",
			gone: []linkRow{provisionalRow("p1", "2026-08-05")},
			new:  []linkRow{finalRow("f1", "2026-08-07")},
			want: []replacementPair{{"p1", "f1"}},
		},
		{
			name: "the final row on the same day links",
			gone: []linkRow{provisionalRow("p1", "2026-08-05")},
			new:  []linkRow{finalRow("f1", "2026-08-05")},
			want: []replacementPair{{"p1", "f1"}},
		},
		{
			name: "ten days later still links",
			gone: []linkRow{provisionalRow("p1", "2026-08-05")},
			new:  []linkRow{finalRow("f1", "2026-08-15")},
			want: []replacementPair{{"p1", "f1"}},
		},
		{
			name: "eleven days later links nothing",
			gone: []linkRow{provisionalRow("p1", "2026-08-05")},
			new:  []linkRow{finalRow("f1", "2026-08-16")},
		},
		{
			name: "a final row booked before the provisional row links nothing",
			gone: []linkRow{provisionalRow("p1", "2026-08-05")},
			new:  []linkRow{finalRow("f1", "2026-08-04")},
		},
		{
			name: "a different purchase date links nothing",
			gone: []linkRow{provisionalRow("p1", "2026-08-05")},
			new:  []linkRow{modified(finalRow("f1", "2026-08-07"), func(r *linkRow) { r.matchDate = "2026-08-04" })},
		},
		{
			name: "a missing purchase date on the final row links nothing",
			gone: []linkRow{provisionalRow("p1", "2026-08-05")},
			new:  []linkRow{modified(finalRow("f1", "2026-08-07"), func(r *linkRow) { r.matchDate = "" })},
		},
		{
			name: "a missing purchase date on both rows links nothing",
			gone: []linkRow{modified(provisionalRow("p1", "2026-08-05"), func(r *linkRow) { r.matchDate = "" })},
			new:  []linkRow{modified(finalRow("f1", "2026-08-07"), func(r *linkRow) { r.matchDate = "" })},
		},
		{
			name: "a different amount links nothing",
			gone: []linkRow{provisionalRow("p1", "2026-08-05")},
			new:  []linkRow{modified(finalRow("f1", "2026-08-07"), func(r *linkRow) { r.amount = "23.51" })},
		},
		{
			name: "a different direction links nothing",
			gone: []linkRow{provisionalRow("p1", "2026-08-05")},
			new:  []linkRow{modified(finalRow("f1", "2026-08-07"), func(r *linkRow) { r.creditDebit = "credit" })},
		},
		{
			name: "a different currency links nothing",
			gone: []linkRow{provisionalRow("p1", "2026-08-05")},
			new:  []linkRow{modified(finalRow("f1", "2026-08-07"), func(r *linkRow) { r.currency = "USD" })},
		},
		{
			name: "two and two pair in booking order",
			gone: []linkRow{provisionalRow("p2", "2026-08-06"), provisionalRow("p1", "2026-08-05")},
			new:  []linkRow{finalRow("f2", "2026-08-08"), finalRow("f1", "2026-08-07")},
			want: []replacementPair{{"p1", "f1"}, {"p2", "f2"}},
		},
		{
			name: "two and two on one day pair by identity",
			gone: []linkRow{provisionalRow("pb", "2026-08-05"), provisionalRow("pa", "2026-08-05")},
			new:  []linkRow{finalRow("fb", "2026-08-07"), finalRow("fa", "2026-08-07")},
			want: []replacementPair{{"pa", "fa"}, {"pb", "fb"}},
		},
		{
			name: "two disappeared and one new links nothing",
			gone: []linkRow{provisionalRow("p1", "2026-08-05"), provisionalRow("p2", "2026-08-06")},
			new:  []linkRow{finalRow("f1", "2026-08-07")},
		},
		{
			name: "one disappeared and two new links nothing",
			gone: []linkRow{provisionalRow("p1", "2026-08-05")},
			new:  []linkRow{finalRow("f1", "2026-08-07"), finalRow("f2", "2026-08-08")},
		},
		{
			name: "a pair outside the window sinks its whole group",
			gone: []linkRow{provisionalRow("p1", "2026-08-05"), provisionalRow("p2", "2026-08-06")},
			new:  []linkRow{finalRow("f1", "2026-08-07"), finalRow("f2", "2026-08-20")},
		},
		{
			name: "groups are independent",
			gone: []linkRow{
				provisionalRow("p1", "2026-08-05"),
				modified(provisionalRow("q1", "2026-08-05"), func(r *linkRow) { r.amount = "9.00" }),
				modified(provisionalRow("q2", "2026-08-06"), func(r *linkRow) { r.amount = "9.00" }),
			},
			new: []linkRow{
				finalRow("f1", "2026-08-07"),
				modified(finalRow("g1", "2026-08-07"), func(r *linkRow) { r.amount = "9.00" }),
			},
			want: []replacementPair{{"p1", "f1"}},
		},
		{
			name: "nothing disappeared links nothing",
			new:  []linkRow{finalRow("f1", "2026-08-07")},
		},
		{
			name: "nothing new links nothing",
			gone: []linkRow{provisionalRow("p1", "2026-08-05")},
		},
		{
			name: "an unreadable booking date links nothing",
			gone: []linkRow{provisionalRow("p1", "not-a-date")},
			new:  []linkRow{finalRow("f1", "2026-08-07")},
		},
	}
	for _, c := range cases {
		got := linkReplacements(c.gone, c.new)
		if len(got) == 0 && len(c.want) == 0 {
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: pairs = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestLinkReplacementsIgnoresInputOrder(t *testing.T) {
	t.Parallel()
	gone := []linkRow{
		provisionalRow("p1", "2026-08-05"), provisionalRow("p2", "2026-08-06"), provisionalRow("p3", "2026-08-06"),
		modified(provisionalRow("q1", "2026-08-04"), func(r *linkRow) { r.amount = "4.20" }),
	}
	added := []linkRow{
		finalRow("f1", "2026-08-07"), finalRow("f2", "2026-08-08"), finalRow("f3", "2026-08-08"),
		modified(finalRow("g1", "2026-08-06"), func(r *linkRow) { r.amount = "4.20" }),
	}
	want := linkReplacements(gone, added)
	if len(want) != 4 {
		t.Fatalf("baseline pairs = %v", want)
	}
	random := rand.New(rand.NewSource(1)) //nolint:gosec // A seeded, reproducible shuffle order, not a secret.
	for attempt := 0; attempt < 50; attempt++ {
		shuffledGone := append([]linkRow(nil), gone...)
		shuffledNew := append([]linkRow(nil), added...)
		random.Shuffle(len(shuffledGone), func(i, j int) { shuffledGone[i], shuffledGone[j] = shuffledGone[j], shuffledGone[i] })
		random.Shuffle(len(shuffledNew), func(i, j int) { shuffledNew[i], shuffledNew[j] = shuffledNew[j], shuffledNew[i] })
		if got := linkReplacements(shuffledGone, shuffledNew); !reflect.DeepEqual(got, want) {
			t.Fatalf("attempt %d: pairs = %v, want %v", attempt, got, want)
		}
	}
}
