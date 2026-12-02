package fetch

import (
	"context"
	"errors"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
)

// Trigger names why a fetch ran. It is recorded on every attempt and is audit data, never a
// behavioral switch beyond the schedule it applies.
const (
	triggerScheduled = "scheduled"
	triggerManual    = "manual"
)

// Result reports one fetch in counts and classes only. No account name, IBAN, amount, or
// description ever appears in a result, a log line, or the dashboard.
type Result struct {
	ConnectionID        string
	Accounts            int
	SkippedForReview    int
	Inserted            int
	Changed             int
	Unchanged           int
	Unusable            int
	PendingSkipped      int
	OutOfWindow         int
	AmbiguousReferences int
	SupersededVersions  int
	// VanishedRows counts stored bank rows that left the feed inside the fetch window;
	// VanishGuardTrips counts accounts whose response looked too incomplete to judge.
	VanishedRows     int
	VanishGuardTrips int
	// ReplacedVersions counts provisional bank rows that were replaced in place by their final
	// version.
	ReplacedVersions int
	// BalancesSkipped counts balances that were not stored this run (unavailable, rate limited,
	// malformed, unusable). It never makes a fetch fail.
	BalancesSkipped int
	FailureClass    string
}

// Fetch runs one connection now. `manual` marks an administrator-triggered refresh, which is still
// unattended traffic and still counts against the daily cap.
func (s *Service) Fetch(ctx context.Context, connectionID string, manual bool) (Result, error) {
	identifier, err := envelope.ParseUUID(connectionID)
	if err != nil {
		return Result{}, ErrConnectionNotFound
	}
	trigger := triggerScheduled
	if manual {
		trigger = triggerManual
	}
	if !s.running.TryLock() {
		return Result{}, ErrFetchInProgress
	}
	defer s.running.Unlock()
	s.stopped = false

	return s.fetchLocked(ctx, identifier, trigger)
}

func (s *Service) fetchLocked(ctx context.Context, connectionID [16]byte, trigger string) (Result, error) {
	// Read before any account UID, so the session names the authorization those UIDs belong to.
	session, err := s.requireFetchableConnection(ctx, connectionID)
	if err != nil {
		return Result{}, err
	}
	now := s.now().UTC()
	allowed, err := s.withinRateCap(ctx, connectionID, now)
	if err != nil {
		return Result{}, err
	}
	if !allowed {
		return Result{}, ErrRateLimited
	}
	schedule, err := s.Schedule(ctx)
	if err != nil {
		return Result{}, err
	}
	attemptID, err := s.startAttempt(ctx, connectionID, trigger, now)
	if err != nil {
		return Result{}, err
	}
	result := Result{ConnectionID: envelope.FormatUUID(connectionID)}
	targets, skipped, err := s.accountsFor(ctx, connectionID)
	result.SkippedForReview = skipped
	if err != nil {
		return s.finishAttempt(ctx, attemptID, connectionID, session, result, "internal", schedule)
	}
	if len(targets) > 0 {
		if err := s.guard(ctx, s.beforeContact); err != nil {
			return s.finishAttempt(ctx, attemptID, connectionID, session, result, "internal", schedule)
		}
		// The durable marker goes down immediately before the first outbound request, so the rolling
		// cap counts bank access rather than intent.
		if err := s.markProviderContact(ctx, attemptID, now); err != nil {
			return s.finishAttempt(ctx, attemptID, connectionID, session, result, "internal", schedule)
		}
	}
	var failure error
	balances := &balanceRun{enabled: s.balancesEnabled(ctx)}
	for _, target := range targets {
		accountResult, err := s.fetchAccount(ctx, target, schedule, now, balances)
		result.Accounts++
		result.BalancesSkipped += accountResult.BalancesSkipped
		result.Inserted += accountResult.Inserted
		result.Changed += accountResult.Changed
		result.Unchanged += accountResult.Unchanged
		result.Unusable += accountResult.Unusable
		result.PendingSkipped += accountResult.PendingSkipped
		result.OutOfWindow += accountResult.OutOfWindow
		result.AmbiguousReferences += accountResult.AmbiguousReferences
		result.SupersededVersions += accountResult.SupersededVersions
		result.VanishedRows += accountResult.VanishedRows
		result.VanishGuardTrips += accountResult.VanishGuardTrips
		result.ReplacedVersions += accountResult.ReplacedVersions
		if err == nil {
			continue
		}
		failure = err
		if connectionLevelFailure(err) {
			break
		}
	}
	class := ""
	if failure != nil {
		class = eb.FailureClass(failure)
	}

	return s.finishAttempt(ctx, attemptID, connectionID, session, result, class, schedule)
}

// connectionLevelFailure reports whether the failure will repeat for every remaining account, so
// the fetch stops instead of hammering the provider with calls that cannot succeed.
func connectionLevelFailure(err error) bool {
	return errors.Is(err, ErrStopped) ||
		errors.Is(err, ErrConnectionDisconnected) ||
		errors.Is(err, eb.ErrNotConfigured) ||
		errors.Is(err, eb.ErrInvalidCredential) ||
		errors.Is(err, eb.ErrConsentExpired) ||
		errors.Is(err, eb.ErrRateLimited) ||
		errors.Is(err, banking.ErrUsageLimit) ||
		errors.Is(err, eb.ErrNetwork)
}

type accountResult struct {
	Inserted            int
	Changed             int
	Unchanged           int
	Unusable            int
	PendingSkipped      int
	OutOfWindow         int
	AmbiguousReferences int
	SupersededVersions  int
	VanishedRows        int
	VanishGuardTrips    int
	ReplacedVersions    int
	BalancesSkipped     int
}

func (s *Service) fetchAccount(
	ctx context.Context,
	target accountTarget,
	schedule Schedule,
	now time.Time,
	balances *balanceRun,
) (accountResult, error) {
	from, to := window(target.watermark, schedule, now)
	if err := s.guard(ctx, s.beforeContact); err != nil {
		return accountResult{}, err
	}
	rows, err := s.retrieve(ctx, target, from, to)
	if err != nil {
		return accountResult{}, err
	}
	result := accountResult{
		Unusable:           rows.unusable,
		PendingSkipped:     rows.pendingSkipped,
		OutOfWindow:        rows.outOfWindow,
		SupersededVersions: rows.superseded,
	}
	contents := rows.contents
	// The watermark only advances over a window the connector actually stored end to end.
	counts, err := s.storeAccount(
		ctx, target, accountRows{
			contents: contents, matchDates: rows.matchDates, from: rows.from, to: to,
			earlierVersions: rows.earlierVersions,
		}, now,
	)
	if err != nil {
		return result, err
	}
	result.Inserted = counts.inserted
	result.Changed = counts.changed
	result.Unchanged = counts.unchanged
	result.AmbiguousReferences = counts.ambiguous
	result.VanishedRows = counts.vanished
	result.VanishGuardTrips = counts.vanishGuardTrips
	result.ReplacedVersions = counts.replaced
	// Only after the transactions are committed, and it can never change the outcome.
	if s.fetchBalance(ctx, target, balances, now) {
		result.BalancesSkipped++
	}

	return result, nil
}
