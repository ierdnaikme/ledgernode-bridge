package vault

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/fetch"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// BatchRoom is the room one batch may need: a batch's payload is at most 8 MiB (spec/outbox.md,
// section 2). A sync asks for twice the database plus this before it contacts a bank
// (spec/operations.md, section 7).
const BatchRoom = 8 << 20

// errMarkerSeen stops a fetch that found a revoke marker (spec/storage.md, section 4).
var errMarkerSeen = errors.New("vault: a revoke marker was found")

// FetchConfig is what a sync's fetch needs besides the session.
type FetchConfig struct {
	// EnableBanking and GoCardless are the providers' transaction sources.
	EnableBanking fetch.TransactionSource
	GoCardless    fetch.GoCardlessSource
	// Recipient is the pairing the sync is for.
	Recipient wire.UUID
	// Deadline is the job's hard limit.
	Deadline time.Time
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// FetchOutcome is what a sync's fetch did, in classes and counts only.
type FetchOutcome struct {
	// Class is the failure class to report for the fetch (api.None when complete). A class that
	// stops the job before any bank contact leaves Contacted false.
	Class api.Class
	// Seen is every class the fetch met, Class among them.
	Seen []api.Class
	// Contacted reports that the fetch ran its pass over the banks.
	Contacted bool
	// MarkerStopped reports that a revoke marker stopped the fetch; the markers were then applied
	// and the root rotated. Revoked reports that the marker named this sync's own pairing.
	MarkerStopped bool
	Revoked       bool
	// Pass is the bank pass's counts.
	Pass fetch.PhoneOutcome
}

// DeliveryClass is the class to report with a delivery built after the fetch, and whether to build one
// at all: not when the fetch was stopped before any bank contact, or its own pairing was revoked.
//
// A bank that fails never holds back the rows of the others. The expected failures are warnings that a
// delivery carries. It can't carry internal, so one bank's unexpected failure is reported as
// fetch_incomplete there: the batches are valid, and another sync is needed.
func (o FetchOutcome) DeliveryClass() (api.Class, bool) {
	if !o.Contacted || o.Revoked {
		return o.Class, false
	}
	seen := make([]api.Class, 0, len(o.Seen))
	for _, c := range o.Seen {
		if c == api.Internal {
			c = api.FetchIncomplete
		}
		seen = append(seen, c)
	}
	return api.Select(seen), true
}

// Fetch runs a sync's fetch. It contacts no bank when this open found a restored copy, while a
// rotation is owed, the disk lacks room
// for twice the database plus one batch, builds are paused, or a delivery to the pairing is open.
// Before each bank contact and each commit of fetched rows it looks for revoke markers; one stops
// the fetch, and the markers are applied and the root rotated in the same run.
func (s *Session) Fetch(ctx context.Context, cfg FetchConfig) (FetchOutcome, error) {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	var out FetchOutcome
	blocked, err := s.fetchBlocked(ctx, cfg.Recipient)
	if err != nil {
		return out, err
	}
	if len(blocked) > 0 {
		out.Seen, out.Class = blocked, api.Select(blocked)
		return out, nil
	}

	// The guard runs inside the fetch's transaction too, so it reads marker files only, against the
	// pairings held when the pass began; the pass changes no pairing.
	held, err := s.heldRecipients(ctx)
	if err != nil {
		return out, err
	}
	markerSeen := false
	guard := func(context.Context) error {
		seen, err := s.markerSeen(held)
		if err != nil {
			markerSeen = true
			return err
		}
		if seen {
			markerSeen = true
			return errMarkerSeen
		}
		return nil
	}
	service := fetch.NewService(s.db.DB, cfg.EnableBanking, fetch.Config{
		GoCardless:    cfg.GoCardless,
		Now:           now,
		BeforeContact: guard,
		BeforeCommit:  guard,
	})
	out.Contacted = true
	pass, err := service.PhoneFetch(ctx, cfg.Deadline)
	out.Pass = pass
	if err != nil {
		return out, err
	}
	if markerSeen {
		out.MarkerStopped = true
		if err := s.settleMidRun(ctx, now()); err != nil {
			return out, err
		}
		var paired int
		if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM pairing WHERE recipient_id = ?`,
			cfg.Recipient.Bytes()).Scan(&paired); err != nil {
			return out, err
		}
		out.Revoked = paired == 0
	}
	out.Seen = passClasses(pass)
	if out.Revoked {
		// The spec gives no class for a sync whose own pairing was revoked while it ran; front
		// refuses that phone from here on, so no one reads it.
		out.Seen = append(out.Seen, api.Internal)
	}
	out.Class = api.Select(out.Seen)
	return out, nil
}

// fetchBlocked returns the classes that stop a sync before any bank contact.
func (s *Session) fetchBlocked(ctx context.Context, recipient wire.UUID) ([]api.Class, error) {
	var owed, paused, open int
	if err := s.db.QueryRowContext(ctx, `SELECT
        (SELECT rotation_owed FROM vault_state WHERE singleton = 1),
        (SELECT count(*) FROM builds_paused),
        (SELECT count(*) FROM deliveries WHERE recipient_id = ? AND state = 'open')`,
		recipient.Bytes()).Scan(&owed, &paused, &open); err != nil {
		return nil, fmt.Errorf("vault: read what blocks a fetch: %w", err)
	}
	var blocked []api.Class
	if s.restoredCopy {
		blocked = append(blocked, api.RestoredCopy)
	}
	if owed != 0 || s.gate.RotationOwed {
		blocked = append(blocked, api.RotationOwed)
	}
	if paused != 0 {
		blocked = append(blocked, api.BuildsPaused)
	}
	if open != 0 {
		blocked = append(blocked, api.DeliveryOpen)
	}
	switch err := s.checkRoom(BatchRoom); {
	case errors.Is(err, durable.ErrNoRoom):
		blocked = append(blocked, api.DiskFull)
	case err != nil:
		return nil, err
	}
	return blocked, nil
}

// heldRecipients lists the recipients the database holds a pairing or a device slot for.
func (s *Session) heldRecipients(ctx context.Context) (map[wire.UUID]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT recipient_id FROM pairing
        UNION SELECT recipient_id FROM slots WHERE kind = 'device'`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	held := map[wire.UUID]bool{}
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		if len(b) != len(wire.UUID{}) {
			return nil, errors.New("vault: a stored recipient id is not 16 bytes")
		}
		held[wire.UUID(b)] = true
	}
	return held, rows.Err()
}

// markerSeen reports whether a revoke marker names a held recipient. A marker directory that is
// missing or can't be read stops every pairing.
func (s *Session) markerSeen(held map[wire.UUID]bool) (bool, error) {
	if !markers.HasDir(s.root, s.gate.ConnectorID) {
		return true, nil
	}
	ids, err := markers.List(s.root, s.gate.ConnectorID)
	if err != nil {
		return true, err
	}
	for _, id := range ids {
		if held[id] {
			return true, nil
		}
	}
	return false, nil
}

// settleMidRun applies the markers a running session found, deletes the revoked pairings'
// outboxes, and rotates the root. When the session's own slot was revoked the gate is not repaired
// here: the rotation publishes the new gate, made from the database.
func (s *Session) settleMidRun(ctx context.Context, now time.Time) error {
	revoked, err := s.applyMarkers(ctx, now)
	if err != nil {
		return err
	}
	for _, id := range revoked {
		if err := durable.RemoveAll("outbox", s.root.OutboxDir(id)); err != nil {
			return err
		}
	}
	if err := s.repairGate(ctx); err != nil && !errors.Is(err, ErrRevoked) {
		return err
	}
	var owed int
	if err := s.db.QueryRowContext(ctx, `SELECT rotation_owed FROM vault_state WHERE singleton = 1`).Scan(&owed); err != nil {
		return err
	}
	if owed == 0 {
		return nil
	}
	return s.Rotate(ctx, Change{}, now)
}

// passClasses maps a bank pass onto the job's failure classes (spec/api.md, section 3).
func passClasses(pass fetch.PhoneOutcome) []api.Class {
	var seen []api.Class
	if pass.RateLimited > 0 {
		seen = append(seen, api.BridgeRateLimited)
	}
	for _, failure := range pass.Failures {
		seen = append(seen, providerClass(failure))
	}
	// A failure or the cap already says why rows were left behind; fetch_incomplete is for a
	// limit of the pass itself (connections over the batch, the deadline).
	if pass.Incomplete && !pass.Stopped && len(seen) == 0 {
		seen = append(seen, api.FetchIncomplete)
	}
	return seen
}

// providerClass maps a provider failure (banking.FailureClass) onto a job class.
func providerClass(failure string) api.Class {
	switch failure {
	case banking.FailureClass(banking.ErrConsentExpired), banking.FailureClass(banking.ErrInvalidCredential),
		banking.FailureClass(banking.ErrNotConfigured), banking.FailureClass(banking.ErrBankRejectedAccess),
		banking.FailureClass(banking.ErrNoAccounts):
		return api.BankAttentionRequired
	case banking.FailureClass(banking.ErrRateLimited), banking.FailureClass(banking.ErrUsageLimit):
		return api.ProviderRateLimited
	case banking.FailureClass(banking.ErrBankUnavailable), banking.FailureClass(banking.ErrNetwork),
		banking.FailureClass(banking.ErrResponseTooLarge), banking.FailureClass(banking.ErrMalformedResponse),
		banking.FailureClass(banking.ErrUnsupportedPeriod):
		return api.ProviderUnavailable
	}
	return api.Internal
}
