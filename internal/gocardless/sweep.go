package gocardless

import (
	"context"
	"errors"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

// sweepTimeout bounds one background sweep, including every deletion it makes.
const sweepTimeout = 30 * time.Second

// SweepAbandonedRequisitions deletes the requisitions of authorizations that never completed: a
// state that expired before its callback, one a disconnect failed, or one whose callback the plane
// refused. Such a requisition stays live at GoCardless, able to read the bank, until someone
// deletes it. A row is forgotten only when the provider confirms the deletion (200 or 404); any
// other result leaves it for the next sweep. Without credentials there is nothing to call, so the
// sweep stops quietly and keeps every row.
//
// The lifecycle lock is held only for the database read. A completion holds it from claim to
// commit, and its claimed state is failed until then, so reading under the lock keeps an in-flight
// completion's requisition out of the list. The deletions run unlocked: a listed state can never be
// claimed again, so no later completion can adopt its requisition, and holding the lock across
// network calls would stall every authorization and disconnect behind a slow provider.
func (s *Service) SweepAbandonedRequisitions(ctx context.Context) error {
	s.lifecycle.Lock()
	abandoned, err := banking.AbandonedRequisitions(ctx, s.database, providerGoCardless, s.now().UTC())
	s.lifecycle.Unlock()
	if err != nil {
		return err
	}
	for _, entry := range abandoned {
		err := s.client.DeleteRequisition(ctx, entry.RequisitionID)
		if errors.Is(err, ErrNotConfigured) {
			return nil
		}
		if errors.Is(err, ErrRateLimited) || errors.Is(err, ErrUsageLimit) {
			// Every further deletion would be refused too; the next sweep resumes.
			return nil
		}
		if err != nil {
			continue
		}
		if err := banking.ClearRequisition(ctx, s.database, entry.Digest); err != nil {
			return err
		}
	}

	return nil
}

// StartAbandonedSweep runs one sweep in the background on its own bounded context, tracked so a
// reseal waits for it. Its outcome is ignored: whatever it could not delete stays recorded for the
// next sweep.
func (s *Service) StartAbandonedSweep() {
	s.background.Add(1)
	go func() {
		defer s.background.Done()
		ctx, cancel := context.WithTimeout(context.Background(), sweepTimeout)
		defer cancel()
		_ = s.SweepAbandonedRequisitions(ctx)
	}()
}
