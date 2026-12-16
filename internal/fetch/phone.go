package fetch

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
)

// A phone-authorized pass is unattended traffic that a person explicitly asked for. It is not
// PSU-present: no PSU headers are sent, the rolling four-contacts-per-day cap still applies, and the
// batch is bounded so one job can never walk the whole installation.

const (
	// PhoneBatchLimit caps how many connections one phone-authorized job may select.
	PhoneBatchLimit = 8
	// PhoneConnectionBudget is the most time one connection may take.
	PhoneConnectionBudget = 3 * time.Minute
	// PhoneConnectionFloor is the least time a connection is given, when that much budget remains.
	PhoneConnectionFloor = 90 * time.Second
	// PhoneFetchBudget caps the whole fetch phase. Each provider HTTP request inside it is
	// separately capped at thirty seconds by the Enable Banking client.
	PhoneFetchBudget = 12 * time.Minute

	triggerPhoneAuthorized = "phone_authorized"
)

// PhoneOutcome reports one bounded phone-authorized pass in counts and classes only.
type PhoneOutcome struct {
	// Eligible is how many connections were eligible at the batch snapshot.
	Eligible int
	// Selected is how many the bounded batch actually took.
	Selected int
	// Completed is how many of those were checked to completion.
	Completed int
	// Results holds one entry per attempted connection.
	Results []Result
	// RateLimited counts connections the local rolling cap blocked.
	RateLimited int
	// Failures holds the coarse provider failure classes observed.
	Failures []string
	// Incomplete reports that eligible work remains: the batch limit, the deadline, or a scoped
	// failure left a connection unvisited or unfinished.
	Incomplete bool
	// Stopped reports that a guard stopped the pass (ErrStopped); no connection was visited after.
	Stopped bool
}

// PhoneFetch runs one bounded, phone-authorized pass.
//
// It snapshots the eligible connections, orders them by least-recent provider contact and then by
// identifier, takes at most PhoneBatchLimit of them, and gives each a fair share of the remaining
// budget. Connections outside the batch stay unattempted, which is exactly why they sort first on
// the next explicit job.
func (s *Service) PhoneFetch(ctx context.Context, deadline time.Time) (PhoneOutcome, error) {
	s.running.Lock()
	defer s.running.Unlock()
	s.stopped = false

	eligible, err := s.eligibleConnections(ctx)
	if err != nil {
		return PhoneOutcome{}, err
	}
	outcome := PhoneOutcome{Eligible: len(eligible)}
	selected := eligible
	if len(selected) > PhoneBatchLimit {
		selected = selected[:PhoneBatchLimit]
		outcome.Incomplete = true
	}
	outcome.Selected = len(selected)
	if len(selected) == 0 {
		return outcome, nil
	}

	phaseEnd := s.now().UTC().Add(PhoneFetchBudget)
	if phaseEnd.After(deadline) {
		phaseEnd = deadline
	}
	for index, connectionID := range selected {
		now := s.now().UTC()
		if !now.Before(phaseEnd) {
			// The phase is spent. Everything left is honestly unvisited, never silently complete.
			outcome.Incomplete = true

			break
		}
		share := connectionShare(len(selected)-index, phaseEnd.Sub(now))
		result, err := s.runPhoneConnection(ctx, connectionID, share)
		if s.stopped {
			outcome.Stopped = true
			outcome.Incomplete = true
			if err == nil {
				outcome.Results = append(outcome.Results, result)
			}

			return outcome, nil
		}
		switch {
		case errors.Is(err, ErrRateLimited):
			outcome.RateLimited++
			outcome.Incomplete = true
		case errors.Is(err, ErrConnectionDisconnected), errors.Is(err, ErrNoAccounts):
			// The connection stopped being eligible between the snapshot and its turn. It is not
			// work left undone.
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			outcome.Incomplete = true

			return outcome, nil
		case err != nil:
			return outcome, err
		default:
			outcome.Results = append(outcome.Results, result)
			if result.FailureClass == "" {
				outcome.Completed++
			} else {
				outcome.Incomplete = true
				outcome.Failures = append(outcome.Failures, result.FailureClass)
			}
		}
		if ctx.Err() != nil {
			outcome.Incomplete = true

			return outcome, nil
		}
	}

	return outcome, nil
}

// connectionShare divides the remaining phase budget fairly, then clips it to the per-connection
// bounds. A connection never receives more than three minutes and never less than ninety seconds
// unless that much budget no longer exists.
func connectionShare(remainingConnections int, remainingBudget time.Duration) time.Duration {
	if remainingConnections < 1 {
		remainingConnections = 1
	}
	share := remainingBudget / time.Duration(remainingConnections)
	if share > PhoneConnectionBudget {
		share = PhoneConnectionBudget
	}
	if share < PhoneConnectionFloor {
		share = PhoneConnectionFloor
	}
	if share > remainingBudget {
		share = remainingBudget
	}

	return share
}

// runPhoneConnection fetches one connection inside its own budget. The mutex is already held.
func (s *Service) runPhoneConnection(
	ctx context.Context,
	connectionID [16]byte,
	budget time.Duration,
) (Result, error) {
	connectionContext, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	result, err := s.fetchLocked(connectionContext, connectionID, triggerPhoneAuthorized)
	if err == nil {
		return result, nil
	}
	// A connection that ran out of its own share is an incomplete connection, not a failed job:
	// the durable marker already recorded whether the bank was contacted.
	if connectionContext.Err() != nil && ctx.Err() == nil {
		return Result{
			ConnectionID: envelope.FormatUUID(connectionID),
			FailureClass: eb.FailureClass(eb.ErrNetwork),
		}, nil
	}

	return result, err
}

// eligibleConnections snapshots active, nondisconnected connections ordered by least-recent provider
// contact and then by identifier. An unvisited connection has no contact at all, so it sorts ahead
// of every connection a previous job completed.
func (s *Service) eligibleConnections(ctx context.Context) ([][16]byte, error) {
	rows, err := s.database.QueryContext(ctx, `
		SELECT c.id, COALESCE(MAX(a.provider_contacted_at), 0) AS contacted
		FROM bank_connections c
		LEFT JOIN fetch_attempts a ON a.connection_id = c.id
		WHERE c.disconnected_at IS NULL
		GROUP BY c.id
		ORDER BY contacted ASC, c.id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("select eligible connections: %w", err)
	}
	defer func() { _ = rows.Close() }()
	eligible := make([][16]byte, 0, PhoneBatchLimit)
	for rows.Next() {
		var identifier []byte
		var contacted int64
		if err := rows.Scan(&identifier, &contacted); err != nil {
			return nil, fmt.Errorf("scan eligible connection: %w", err)
		}
		if len(identifier) != 16 {
			return nil, errors.New("stored bank connection is invalid")
		}
		var connectionID [16]byte
		copy(connectionID[:], identifier)
		eligible = append(eligible, connectionID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate eligible connections: %w", err)
	}

	return eligible, nil
}
