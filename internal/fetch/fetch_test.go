package fetch

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
)

func TestFirstFetchUsesTheInitialHistoryWindow(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	harness.source.transactions["uid-1"] = []eb.Transaction{
		bookedTransaction("REF-1", "12.34"),
		bookedTransaction("REF-2", "56.78"),
	}

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Accounts != 1 || result.Inserted != 2 || result.Changed != 0 || result.Unusable != 0 {
		t.Fatalf("result = %+v", result)
	}
	calls := harness.source.callsFor("uid-1")
	if len(calls) != 1 {
		t.Fatalf("calls = %+v", calls)
	}
	if calls[0].From != "2026-05-09" || calls[0].To != "2026-08-07" {
		t.Fatalf("window = %s..%s", calls[0].From, calls[0].To)
	}
	if harness.watermark(t, key) != "2026-08-07" {
		t.Fatalf("watermark = %q", harness.watermark(t, key))
	}
	rows := harness.storedRows(t, key)
	if len(rows) != 2 || rows[0].Kind != "reference" || rows[0].Identity != "REF-1" {
		t.Fatalf("rows = %+v", rows)
	}
	if len(rows[0].Digest) != 64 {
		t.Fatalf("digest = %q", rows[0].Digest)
	}
}

func TestFetchRejectsNormalizedRowsOutsideTheRequestedWindow(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	if err := harness.service.UpdateSchedule(context.Background(), 24*time.Hour, 14); err != nil {
		t.Fatal(err)
	}
	harness.now = time.Date(2026, time.September, 12, 21, 9, 0, 0, time.UTC)
	before := bookedTransaction("BEFORE", "1.00")
	before.BookingDate = "2026-05-13"
	fromBoundary := bookedTransaction("FROM", "2.00")
	fromBoundary.BookingDate = "2026-08-29"
	toBoundary := bookedTransaction("TO", "3.00")
	toBoundary.BookingDate = "2026-09-12"
	after := bookedTransaction("AFTER", "4.00")
	after.BookingDate = ""
	after.ValueDate = "2026-09-13"
	harness.source.transactions["uid-1"] = []eb.Transaction{
		before, fromBoundary, toBoundary, after,
	}

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 2 || result.OutOfWindow != 2 || result.Unusable != 0 {
		t.Fatalf("result = %+v", result)
	}
	calls := harness.source.callsFor("uid-1")
	if len(calls) != 1 || calls[0].From != "2026-08-29" || calls[0].To != "2026-09-12" {
		t.Fatalf("calls = %+v", calls)
	}
	rows := harness.storedRows(t, key)
	if len(rows) != 2 {
		t.Fatalf("stored rows = %+v", rows)
	}
	for _, row := range rows {
		if row.Identity == "BEFORE" || row.Identity == "AFTER" {
			t.Fatalf("out-of-window row was stored: %+v", row)
		}
	}
	if harness.watermark(t, key) != "2026-09-12" {
		t.Fatalf("watermark = %q", harness.watermark(t, key))
	}
	statuses, err := harness.service.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	status := statuses[harness.connectionID()]
	if status.LastOutOfWindow != 2 || status.Transactions != 2 || status.LastClass != "ok" {
		t.Fatalf("status = %+v", status)
	}
	var attemptCount int
	if err := harness.database.QueryRowContext(context.Background(), `
		SELECT out_of_window FROM fetch_attempts
		WHERE connection_id = ? ORDER BY id DESC LIMIT 1
	`, harness.connection[:]).Scan(&attemptCount); err != nil {
		t.Fatal(err)
	}
	if attemptCount != 2 {
		t.Fatalf("attempt out_of_window = %d", attemptCount)
	}
}

func TestSecondFetchOverlapsAndDeduplicates(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	harness.source.transactions["uid-1"] = []eb.Transaction{bookedTransaction("REF-1", "12.34")}
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	first := harness.storedRows(t, key)

	harness.now = testNow.Add(7 * time.Hour)
	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 0 || result.Changed != 0 || result.Unchanged != 1 {
		t.Fatalf("result = %+v", result)
	}
	calls := harness.source.callsFor("uid-1")
	if len(calls) != 2 {
		t.Fatalf("calls = %+v", calls)
	}
	// The window reaches 30 days behind the watermark; the overlap is free because both sides
	// deduplicate by identity.
	if calls[1].From != "2026-07-08" || calls[1].To != "2026-08-07" {
		t.Fatalf("second window = %s..%s", calls[1].From, calls[1].To)
	}
	second := harness.storedRows(t, key)
	if len(second) != 1 || second[0].Digest != first[0].Digest {
		t.Fatalf("rows = %+v", second)
	}
	if second[0].LastChangedAt != first[0].LastChangedAt {
		t.Fatal("an unchanged row must not be re-dated")
	}
	if second[0].FetchedAt <= first[0].FetchedAt {
		t.Fatal("an unchanged row must still record that it was seen")
	}
}

func TestChangedContentKeepsIdentityAndAdvancesTheDigest(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	harness.source.transactions["uid-1"] = []eb.Transaction{bookedTransaction("REF-1", "12.34")}
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	before := harness.storedRows(t, key)

	harness.now = testNow.Add(7 * time.Hour)
	harness.source.transactions["uid-1"] = []eb.Transaction{bookedTransaction("REF-1", "99.99")}
	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Changed != 1 || result.Inserted != 0 {
		t.Fatalf("result = %+v", result)
	}
	after := harness.storedRows(t, key)
	if len(after) != 1 {
		t.Fatalf("changed content created a second row: %+v", after)
	}
	if after[0].Identity != before[0].Identity {
		t.Fatal("the external identity must survive a content change")
	}
	if after[0].Digest == before[0].Digest || after[0].Amount != "99.99" {
		t.Fatalf("row = %+v", after[0])
	}
	if after[0].LastChangedAt <= before[0].LastChangedAt {
		t.Fatal("a changed row must be re-dated so the next export carries it")
	}
	if after[0].FirstSeenAt != before[0].FirstSeenAt {
		t.Fatal("first_seen_at must not move")
	}
}

func TestReferencelessDuplicatesStayDistinct(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	identical := bookedTransaction("", "5.00")
	harness.source.transactions["uid-1"] = []eb.Transaction{identical, identical}

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 2 {
		t.Fatalf("two identical unreferenced rows collapsed: %+v", result)
	}
	rows := harness.storedRows(t, key)
	if len(rows) != 2 || rows[0].Identity == rows[1].Identity {
		t.Fatalf("rows = %+v", rows)
	}
	if rows[0].Kind != "content" || rows[0].Digest != rows[1].Digest {
		t.Fatalf("rows = %+v", rows)
	}

	// Re-fetching the same pair must not duplicate them again.
	harness.now = testNow.Add(7 * time.Hour)
	result, err = harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 0 || result.Unchanged != 2 {
		t.Fatalf("result = %+v", result)
	}
	if len(harness.storedRows(t, key)) != 2 {
		t.Fatal("re-fetch duplicated unreferenced rows")
	}
}

func TestWatermarkOnlyMovesForward(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	if _, err := harness.database.ExecContext(context.Background(),
		"UPDATE bank_accounts SET fetch_watermark = ? WHERE source_account_key = ?",
		"2026-12-31", key[:],
	); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	if harness.watermark(t, key) != "2026-12-31" {
		t.Fatalf("watermark moved backwards to %q", harness.watermark(t, key))
	}
}

func TestUnusableRowsAreCountedNotDropped(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	unusable := bookedTransaction("REF-2", "1.00")
	unusable.CreditDebitIndicator = "OTHR"
	pending := bookedTransaction("REF-3", "2.00")
	pending.Status = "PDNG"
	harness.source.transactions["uid-1"] = []eb.Transaction{
		bookedTransaction("REF-1", "12.34"), unusable, pending,
	}

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 1 || result.Unusable != 1 || result.PendingSkipped != 1 {
		t.Fatalf("result = %+v", result)
	}
	if result.FailureClass != "" {
		t.Fatalf("unusable rows must not fail the fetch: %+v", result)
	}
	if len(harness.storedRows(t, key)) != 1 {
		t.Fatal("an unusable row was stored")
	}
	statuses, err := harness.service.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	status := statuses[harness.connectionID()]
	if status.LastUnusable != 1 || status.LastClass != "ok" || status.Transactions != 1 {
		t.Fatalf("status = %+v", status)
	}
}

func TestAccountsNeedingReviewAreSkipped(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	harness.addAccount(t, "uid-review", true)
	harness.addAccount(t, "uid-ok", false)
	harness.source.transactions["uid-ok"] = []eb.Transaction{bookedTransaction("REF-1", "1.00")}

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Accounts != 1 || result.SkippedForReview != 1 {
		t.Fatalf("result = %+v", result)
	}
	if len(harness.source.callsFor("uid-review")) != 0 {
		t.Fatal("an ambiguous account must not be fetched")
	}
}

func TestDailyRateCapBlocksTheFifthFetch(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	harness.addAccount(t, "uid-1", false)
	for attempt := 1; attempt <= MaximumAttemptsPerDay; attempt++ {
		if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
			t.Fatalf("attempt %d: %v", attempt, err)
		}
	}
	if _, err := harness.service.Fetch(
		context.Background(), harness.connectionID(), true,
	); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("fifth attempt error = %v", err)
	}
	if len(harness.source.callsFor("uid-1")) != MaximumAttemptsPerDay {
		t.Fatal("a capped fetch still contacted the provider")
	}

	// The cap is a rolling window, not a calendar day.
	harness.now = testNow.Add(25 * time.Hour)
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
}

func TestProviderFailureIsRecordedAsAClass(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	harness.addAccount(t, "uid-1", false)
	harness.source.failures["uid-1"] = eb.ErrConsentExpired

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.FailureClass != "consent_expired" {
		t.Fatalf("result = %+v", result)
	}
	outcome, class, err := harness.service.lastAttempt(context.Background(), harness.connection)
	if err != nil || outcome != "failed" || class.String != "consent_expired" {
		t.Fatalf("attempt = %s / %v, %v", outcome, class, err)
	}
	statuses, err := harness.service.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	status := statuses[harness.connectionID()]
	if status.LastClass != "consent_expired" || status.NextFetchAt == nil {
		t.Fatalf("status = %+v", status)
	}
	if !status.NextFetchAt.After(harness.now) {
		t.Fatal("a failed fetch must still schedule the next one")
	}
}

func TestConnectionLevelFailureStopsBeforeTheNextAccount(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	harness.addAccount(t, "uid-1", false)
	harness.addAccount(t, "uid-2", false)
	harness.source.failures["uid-1"] = eb.ErrInvalidCredential

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.FailureClass != "credentials" {
		t.Fatalf("result = %+v", result)
	}
	if len(harness.source.callsFor("uid-2")) != 0 {
		t.Fatal("a credential failure must not be retried per account")
	}
}

func TestAccountLevelFailureStillFetchesTheOthers(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	harness.addAccount(t, "uid-1", false)
	key := harness.addAccount(t, "uid-2", false)
	harness.source.failures["uid-1"] = eb.ErrUnsupportedPeriod
	harness.source.transactions["uid-2"] = []eb.Transaction{bookedTransaction("REF-1", "1.00")}

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.FailureClass != "unsupported_period" || result.Inserted != 1 {
		t.Fatalf("result = %+v", result)
	}
	if len(harness.storedRows(t, key)) != 1 {
		t.Fatal("a per-account failure lost another account's rows")
	}
}

func TestScheduleBoundsAreEnforced(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	schedule, err := harness.service.Schedule(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if schedule.Interval != 24*time.Hour || schedule.InitialHistoryDays != 90 {
		t.Fatalf("default schedule = %+v", schedule)
	}
	for name, testCase := range map[string]struct {
		interval time.Duration
		history  int
	}{
		"below the unattended-access floor": {MinimumInterval - time.Minute, 90},
		"beyond a week":                     {8 * 24 * time.Hour, 90},
		"no history":                        {24 * time.Hour, 0},
		"unbounded history":                 {24 * time.Hour, 731},
	} {
		if err := harness.service.UpdateSchedule(
			context.Background(), testCase.interval, testCase.history,
		); !errors.Is(err, ErrInvalidSchedule) {
			t.Fatalf("%s error = %v", name, err)
		}
	}
	if err := harness.service.UpdateSchedule(context.Background(), MinimumInterval, 30); err != nil {
		t.Fatal(err)
	}
	schedule, err = harness.service.Schedule(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if schedule.Interval != MinimumInterval || schedule.InitialHistoryDays != 30 {
		t.Fatalf("stored schedule = %+v", schedule)
	}
	if _, err := harness.database.ExecContext(context.Background(), `
		CREATE TRIGGER fail_history_setting
		BEFORE UPDATE OF value ON settings
		WHEN OLD.key = 'fetch_initial_history_days'
		BEGIN
			SELECT RAISE(ABORT, 'injected history failure');
		END
	`); err != nil {
		t.Fatal(err)
	}
	if err := harness.service.UpdateSchedule(context.Background(), 24*time.Hour, 60); err == nil {
		t.Fatal("injected schedule write unexpectedly succeeded")
	}
	schedule, err = harness.service.Schedule(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if schedule.Interval != MinimumInterval || schedule.InitialHistoryDays != 30 {
		t.Fatalf("schedule was partially updated: %+v", schedule)
	}
}

func TestScheduledNextRunStaysWithinJitterBounds(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	harness.addAccount(t, "uid-1", false)
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), false); err != nil {
		t.Fatal(err)
	}
	statuses, err := harness.service.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	next := statuses[harness.connectionID()].NextFetchAt
	if next == nil {
		t.Fatal("no next fetch was scheduled")
	}
	earliest := harness.now.Add(24*time.Hour - defaultJitter)
	latest := harness.now.Add(24*time.Hour + defaultJitter)
	if next.Before(earliest) || next.After(latest) {
		t.Fatalf("next fetch %s outside [%s, %s]", next, earliest, latest)
	}
	if next.Before(harness.now.Add(MinimumInterval)) {
		t.Fatal("jitter must never schedule inside the unattended-access floor")
	}
}

func TestFetchRejectsUnknownConnection(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	for _, identifier := range []string{"", "not-a-uuid", "3f0a1e5c-0000-4000-8000-000000000000"} {
		if _, err := harness.service.Fetch(
			context.Background(), identifier, true,
		); !errors.Is(err, ErrConnectionNotFound) {
			t.Fatalf("connection %q error = %v", identifier, err)
		}
	}
}

func TestFetchRejectsConnectionWithoutAccountsBeforeRecordingAttempt(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)

	if _, err := harness.service.Fetch(
		context.Background(), harness.connectionID(), true,
	); !errors.Is(err, ErrNoAccounts) {
		t.Fatalf("empty connection error = %v", err)
	}
	var attempts int
	if err := harness.database.QueryRowContext(
		context.Background(), "SELECT COUNT(*) FROM fetch_attempts",
	).Scan(&attempts); err != nil {
		t.Fatal(err)
	}
	if attempts != 0 || len(harness.source.calls) != 0 {
		t.Fatalf("empty connection recorded %d attempt(s) and %d provider call(s)", attempts, len(harness.source.calls))
	}
}

// A bank may reuse one entry reference for genuinely different transactions: OP books a rental
// deposit and a service fee under the same reference on the same day. Keyed by that reference the
// two rows collapse into one and a real transaction disappears.
func TestReusedEntryReferenceKeepsBothTransactions(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	deposit := bookedTransaction("202608035936195034912026-08-03", "1800.00")
	deposit.RemittanceInformation = []string{"VUOKRAVAKUUS"}
	fee := bookedTransaction("202608035936195034912026-08-03", "19.95")
	fee.RemittanceInformation = []string{"PALVELUMAKSU"}
	harness.source.transactions["uid-1"] = []eb.Transaction{deposit, fee}

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 2 {
		t.Fatalf("a reused reference lost a transaction: %+v", result)
	}
	if result.Changed != 0 {
		t.Fatalf("a distinct transaction must not read as changed content: %+v", result)
	}
	if result.AmbiguousReferences != 2 {
		t.Fatalf("the reused reference must be reported: %+v", result)
	}
	rows := harness.storedRows(t, key)
	if len(rows) != 2 {
		t.Fatalf("stored rows = %d, want both transactions", len(rows))
	}
	for _, row := range rows {
		// The reference is cleared before the digest, so the digest iOS recomputes over the
		// exported payload matches the one stored here.
		if row.Kind != "content" || row.EntryReference != "" {
			t.Fatalf("ambiguous row kept an unusable reference: %+v", row)
		}
	}
	if rows[0].Digest == rows[1].Digest {
		t.Fatal("two different transactions must not share a digest")
	}

	// Re-fetching the same pair deduplicates rather than duplicating.
	harness.now = testNow.Add(7 * time.Hour)
	result, err = harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 0 || result.Unchanged != 2 {
		t.Fatalf("re-fetch = %+v", result)
	}
	if len(harness.storedRows(t, key)) != 2 {
		t.Fatal("re-fetch duplicated the ambiguous rows")
	}
}

// A reference that is unique keeps working exactly as before, including change detection.
func TestUniqueEntryReferenceStillDrivesChangeDetection(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	harness.source.transactions["uid-1"] = []eb.Transaction{bookedTransaction("REF-1", "10.00")}
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	before := harness.storedRows(t, key)
	if before[0].Kind != "reference" || before[0].EntryReference != "REF-1" {
		t.Fatalf("unique reference was not used as identity: %+v", before[0])
	}

	harness.now = testNow.Add(7 * time.Hour)
	harness.source.transactions["uid-1"] = []eb.Transaction{bookedTransaction("REF-1", "12.00")}
	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Changed != 1 || result.AmbiguousReferences != 0 {
		t.Fatalf("result = %+v", result)
	}
	after := harness.storedRows(t, key)
	if len(after) != 1 || after[0].Identity != before[0].Identity || after[0].Digest == before[0].Digest {
		t.Fatalf("change detection regressed: %+v", after)
	}
}

func TestEntryReferenceReuseOutsideTheFetchWindowPreservesBothSnapshots(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	old := bookedTransaction("REUSED-REF", "10.00")
	old.BookingDate = "2026-07-01"
	harness.source.transactions["uid-1"] = []eb.Transaction{old}
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}

	// The original transaction has left the 30-day overlap. The provider later returns one lone
	// row with the same reference for a different booking date.
	harness.now = testNow.Add(10 * 24 * time.Hour)
	reused := bookedTransaction("REUSED-REF", "20.00")
	reused.BookingDate = "2026-08-16"
	harness.source.transactions["uid-1"] = []eb.Transaction{reused}
	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 1 || result.Changed != 1 || result.AmbiguousReferences != 1 {
		t.Fatalf("reuse result = %+v", result)
	}
	rows := harness.storedRows(t, key)
	if len(rows) != 2 {
		t.Fatalf("reference reuse retained %d rows, want both snapshots: %+v", len(rows), rows)
	}
	for _, row := range rows {
		if row.Kind != "content" || row.EntryReference != "" {
			t.Fatalf("reused reference remained an external identity: %+v", row)
		}
	}

	// Persistent collision evidence applies even when only one side appears in later windows.
	harness.now = harness.now.Add(7 * time.Hour)
	result, err = harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 0 || result.Unchanged != 1 || result.AmbiguousReferences != 1 {
		t.Fatalf("persistent collision result = %+v", result)
	}
	if len(harness.storedRows(t, key)) != 2 {
		t.Fatal("persistent collision evidence duplicated or removed a snapshot")
	}
}

func TestGoCardlessConnectionWithoutASourceFailsAsNotConfigured(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	harness.connection = harness.addConnection(t, "GC Bank", "LU")
	if _, err := harness.database.ExecContext(context.Background(),
		"UPDATE bank_connections SET provider = 'gocardless' WHERE id = ?", harness.connection[:],
	); err != nil {
		t.Fatal(err)
	}
	harness.addAccount(t, "gc-account-1", false)

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.FailureClass != "not_configured" || result.Inserted != 0 {
		t.Fatalf("result = %+v", result)
	}
	if calls := harness.source.callsFor("gc-account-1"); len(calls) != 0 {
		t.Fatalf("Enable Banking was called for a GoCardless account: %+v", calls)
	}
	outcome, class, err := harness.service.lastAttempt(context.Background(), harness.connection)
	if err != nil || outcome != "failed" || class.String != "not_configured" {
		t.Fatalf("attempt = %s / %v, %v", outcome, class, err)
	}
}

// contextSource blocks until the fetch context ends, like a bank slower than the fetch budget.
type contextSource struct{ entered chan<- struct{} }

func (s contextSource) Transactions(ctx context.Context, _, _, _ string) ([]eb.Transaction, error) {
	s.entered <- struct{}{}
	<-ctx.Done()

	return nil, ctx.Err()
}

func TestAttemptIsRecordedAfterTheFetchContextEnds(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	harness.addAccount(t, "uid-1", false)
	entered := make(chan struct{}, 1)
	harness.service.source = contextSource{entered: entered}

	// The context ends only once the provider call is under way, as when a slow bank outlives the
	// budget, so the attempt row exists before the deadline.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-entered
		cancel()
	}()
	if _, err := harness.service.Fetch(ctx, harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	outcome, class, err := harness.service.lastAttempt(context.Background(), harness.connection)
	if err != nil || outcome != "failed" || !class.Valid {
		t.Fatalf("attempt = %s / %v, %v", outcome, class, err)
	}
	var finished sql.NullInt64
	var lastClass sql.NullString
	if err := harness.database.QueryRowContext(context.Background(), `
		SELECT (SELECT finished_at FROM fetch_attempts WHERE connection_id = ?), last_fetch_class
		FROM bank_connections WHERE id = ?
	`, harness.connection[:], harness.connection[:]).Scan(&finished, &lastClass); err != nil {
		t.Fatal(err)
	}
	if !finished.Valid || !lastClass.Valid || lastClass.String != class.String {
		t.Fatalf("finished = %v, last class = %v, attempt class = %v", finished, lastClass, class)
	}
}

func TestCloseInterruptedAttemptsKeepsTheProviderContactMarker(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	started := testNow.Unix()
	if _, err := harness.database.ExecContext(context.Background(), `
		INSERT INTO fetch_attempts(connection_id, trigger_kind, started_at, provider_contacted_at, outcome)
		VALUES (?, 'manual', ?, ?, 'running')
	`, harness.connection[:], started, started); err != nil {
		t.Fatal(err)
	}

	closed, err := harness.service.CloseInterruptedAttempts(context.Background())
	if err != nil || closed != 1 {
		t.Fatalf("closed = %d, err = %v", closed, err)
	}
	var outcome, class string
	var finished, contacted int64
	if err := harness.database.QueryRowContext(context.Background(), `
		SELECT outcome, failure_class, finished_at, provider_contacted_at FROM fetch_attempts
	`).Scan(&outcome, &class, &finished, &contacted); err != nil {
		t.Fatal(err)
	}
	if outcome != "failed" || class != "internal" || finished < started || contacted != started {
		t.Fatalf("attempt = %s / %s / %d / %d", outcome, class, finished, contacted)
	}
	if again, err := harness.service.CloseInterruptedAttempts(context.Background()); err != nil || again != 0 {
		t.Fatalf("second close = %d, %v", again, err)
	}
}

func TestManualFetchReturnsImmediatelyWhileAnotherFetchRuns(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	harness.addAccount(t, "uid-1", false)
	harness.service.running.Lock()
	defer harness.service.running.Unlock()

	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); !errors.Is(err, ErrFetchInProgress) {
		t.Fatalf("error = %v", err)
	}
}

// A row whose only dates are not real days is unusable, never stored: the phone would reject every
// export that carried it (review F-19). An impossible value date beside a real booking date is
// dropped like any other unparseable value date.
func TestRowsWithoutARealDateAreUnusable(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	impossible := bookedTransaction("REF-BAD", "1.00")
	impossible.BookingDate = "2026-02-30"
	impossible.ValueDate = "2026-02-31"
	badValue := bookedTransaction("REF-VALUE", "2.00")
	badValue.ValueDate = "2026-04-31"
	harness.source.transactions["uid-1"] = []eb.Transaction{
		bookedTransaction("REF-1", "12.34"), impossible, badValue,
	}

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 2 || result.Unusable != 1 {
		t.Fatalf("result = %+v", result)
	}
	var stored int
	var nullValueDates int
	if err := harness.database.QueryRowContext(context.Background(), `
		SELECT count(*), count(*) - count(value_date) FROM transactions WHERE source_account_key = ?
	`, key[:]).Scan(&stored, &nullValueDates); err != nil {
		t.Fatal(err)
	}
	if stored != 2 || nullValueDates != 2 {
		t.Fatalf("stored = %d rows, %d without a value date", stored, nullValueDates)
	}
	for _, row := range harness.storedRows(t, key) {
		if row.EntryReference == "REF-BAD" {
			t.Fatal("the row with no real date was stored")
		}
	}
}

// A row the bank books late under a date a week before the last fetch is still requested and
// stored; a future watermark counts as today; and the overlap never reaches past the configured
// initial history (review F-21).
func TestTheFetchOverlapCoversLateBookings(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	harness.now = testNow.Add(11 * 24 * time.Hour)
	late := bookedTransaction("HOLD-1", "42.00")
	late.BookingDate = "2026-07-31"
	harness.source.transactions["uid-1"] = []eb.Transaction{late}
	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 1 || result.OutOfWindow != 0 || len(harness.storedRows(t, key)) != 1 {
		t.Fatalf("late booking = %+v", result)
	}

	// A run under a clock in the future left a future watermark.
	if _, err := harness.database.ExecContext(context.Background(),
		"UPDATE bank_accounts SET fetch_watermark = '2027-01-01' WHERE source_account_key = ?", key[:],
	); err != nil {
		t.Fatal(err)
	}
	harness.now = harness.now.Add(7 * time.Hour)
	if _, err := harness.service.Fetch(context.Background(), harness.connectionID(), true); err != nil {
		t.Fatal(err)
	}
	calls := harness.source.callsFor("uid-1")
	if last := calls[len(calls)-1]; last.From != "2026-07-19" || last.To != "2026-08-18" {
		t.Fatalf("window after a future watermark = %s..%s", last.From, last.To)
	}
}

func TestTheFetchOverlapStaysInsideTheInitialHistory(t *testing.T) {
	t.Parallel()
	for _, check := range []struct {
		watermark, schedule string
		history             int
		from                string
	}{
		{"2026-08-01", "short history", 7, "2026-07-25"},
		{"2026-08-01", "default history", 90, "2026-07-02"},
	} {
		schedule := Schedule{InitialHistoryDays: check.history}
		from, to := window(check.watermark, schedule, testNow)
		if from != check.from || to != "2026-08-07" {
			t.Errorf("%s: window = %s..%s", check.schedule, from, to)
		}
	}
	if from, _ := window("", Schedule{InitialHistoryDays: 7}, testNow); from != "2026-07-31" {
		t.Errorf("first window from = %s", from)
	}
}

// Bank text the phone would reject the whole export for is made safe before it is stored: an entry
// reference with a zero-width space is dropped, so the row takes a content identity, and an
// unassigned scalar in a remittance line is replaced (review N-1).
func TestBankTextIsMadePhoneSafeBeforeItIsStored(t *testing.T) {
	t.Parallel()
	harness := newFetchTest(t)
	key := harness.addAccount(t, "uid-1", false)
	row := bookedTransaction("INV\u200B42", "9.99")
	row.RemittanceInformation = []string{"PAYMENT \u0378"}
	harness.source.transactions["uid-1"] = []eb.Transaction{bookedTransaction("REF-1", "12.34"), row}

	result, err := harness.service.Fetch(context.Background(), harness.connectionID(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 2 || result.Unusable != 0 {
		t.Fatalf("result = %+v", result)
	}
	var kind, remittance string
	var reference sql.NullString
	if err := harness.database.QueryRowContext(context.Background(), `
		SELECT identity_kind, entry_reference, remittance_json FROM transactions
		WHERE source_account_key = ? AND amount_text = '9.99'
	`, key[:]).Scan(&kind, &reference, &remittance); err != nil {
		t.Fatal(err)
	}
	var decoded []string
	if err := json.Unmarshal([]byte(remittance), &decoded); err != nil {
		t.Fatal(err)
	}
	if kind != "content" || reference.Valid || len(decoded) != 1 || decoded[0] != "PAYMENT \uFFFD" {
		t.Fatalf("stored kind=%s reference=%v remittance=%s", kind, reference, remittance)
	}
}
