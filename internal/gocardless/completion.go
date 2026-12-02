package gocardless

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
)

const (
	// completionTimeout bounds the whole callback, under the server's 30-second WriteTimeout.
	completionTimeout = 25 * time.Second
	// completionReserve is held back from account readiness polling so that an account which turns
	// READY late still leaves time for its details read and for the database transaction.
	completionReserve = 4 * time.Second
	// statusLinked is the requisition status after the user finished linking the bank.
	statusLinked = "LN"
)

// AuthorizationResult summarizes one completed authorization for the admin UI.
type AuthorizationResult struct {
	ConnectionID string
	BankName     string
	Country      string
	Accounts     int
	Added        int
	Matched      int
	NeedsReview  int
	Absent       int
	ValidUntil   *time.Time
}

// Requisition reads one requisition. The response must describe the requisition that was asked
// for.
func (c *Client) Requisition(ctx context.Context, requisitionID string) (Requisition, error) {
	segment, err := banking.EscapePathSegment(requisitionID)
	if err != nil {
		return Requisition{}, err
	}
	var requisition Requisition
	if err := c.call(ctx, endpointRequisitionRead, http.MethodGet, "/api/v2/requisitions/"+segment+"/", nil, nil, &requisition); err != nil {
		return Requisition{}, err
	}
	if err := requisition.validate(); err != nil {
		return Requisition{}, err
	}
	if requisition.ID != requisitionID {
		return Requisition{}, banking.ErrMalformedResponse
	}

	return requisition, nil
}

// CompleteAuthorization consumes the callback state, verifies the stored requisition, prepares its
// accounts, and persists the connection. The state is burned before any provider call so a replayed
// or concurrent callback cannot reuse it. Any failure after the claim deletes the requisition
// best-effort; after a renewal commits, the superseded requisition is deleted the same way. Both
// deletions run in the background, never on the response path. A callback whose state is no longer
// claimable also starts a background sweep of abandoned requisitions.
func (s *Service) CompleteAuthorization(ctx context.Context, stateValue string) (AuthorizationResult, error) {
	ctx, cancel := context.WithTimeout(ctx, s.completionTimeout)
	defer cancel()
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()

	claimed, requisition, err := s.claimLinkedRequisition(ctx, stateValue)
	if err != nil {
		if errors.Is(err, ErrInvalidAuthorization) {
			// A late callback for an expired or failed state: the user may well have completed the
			// bank step, so its requisition is a live consent nobody will adopt. Sweeping now
			// deletes it promptly instead of at the next activation.
			s.StartAbandonedSweep()
		}
		return AuthorizationResult{}, err
	}
	deleteNew := func() {
		s.cleanup(func(ctx context.Context) error { return s.client.DeleteRequisition(ctx, claimed.RequisitionID) })
	}
	accounts, err := s.accountsFor(ctx, claimed, requisition)
	if err != nil {
		deleteNew()
		return AuthorizationResult{}, err
	}
	result, previous, err := s.persistAuthorization(ctx, claimed, accounts)
	if err != nil {
		deleteNew()
		return AuthorizationResult{}, err
	}
	if previous != "" && previous != claimed.RequisitionID {
		s.cleanup(func(ctx context.Context) error { return s.client.DeleteRequisition(ctx, previous) })
	}

	return result, nil
}

// persistAuthorization writes the connection, its accounts, and the completed state in one
// transaction. It returns the requisition a renewal superseded, empty for a new connection.
func (s *Service) persistAuthorization(
	ctx context.Context,
	claimed banking.ClaimedState,
	accounts []banking.Account,
) (AuthorizationResult, string, error) {
	if err := ensureUniqueAccountUIDs(accounts); err != nil {
		return AuthorizationResult{}, "", err
	}
	now := s.now().UTC()
	transaction, err := s.database.BeginTx(ctx, nil)
	if err != nil {
		return AuthorizationResult{}, "", fmt.Errorf("begin authorization persistence: %w", err)
	}
	defer func() { _ = transaction.Rollback() }()
	connectionID, previous, err := banking.UpsertConnection(ctx, transaction, banking.ConnectionWrite{
		Provider:          providerGoCardless,
		Renewal:           claimed.Connection,
		SessionID:         claimed.RequisitionID,
		BankName:          claimed.BankName,
		Country:           claimed.Country,
		InstitutionID:     claimed.InstitutionID,
		MaxHistoricalDays: claimed.MaxHistoricalDays,
		ValidUntil:        claimed.ValidUntil,
	}, now, s.randomUUID)
	if err != nil {
		return AuthorizationResult{}, "", err
	}
	outcome, err := banking.PersistAccounts(ctx, transaction, connectionID, accounts, now, s.randomUUID)
	if err != nil {
		return AuthorizationResult{}, "", err
	}
	if err := banking.CompleteState(ctx, transaction, claimed.Digest, now); err != nil {
		return AuthorizationResult{}, "", err
	}
	if err := transaction.Commit(); err != nil {
		return AuthorizationResult{}, "", fmt.Errorf("commit authorization persistence: %w", err)
	}
	result := AuthorizationResult{
		ConnectionID: envelope.FormatUUID(connectionID),
		BankName:     claimed.BankName,
		Country:      claimed.Country,
		Accounts:     len(accounts),
		Added:        outcome.Added,
		Matched:      outcome.Matched,
		NeedsReview:  outcome.NeedsReview,
		Absent:       outcome.Absent,
	}
	if !claimed.ValidUntil.IsZero() {
		expiry := claimed.ValidUntil
		result.ValidUntil = &expiry
	}

	return result, previous, nil
}

func ensureUniqueAccountUIDs(accounts []banking.Account) error {
	seen := make(map[string]struct{}, len(accounts))
	for _, account := range accounts {
		if _, duplicate := seen[account.UID]; duplicate {
			return ErrMalformedResponse
		}
		seen[account.UID] = struct{}{}
	}

	return nil
}

func (s *Service) randomUUID() ([16]byte, error) {
	raw, err := s.randomBytes(16)
	if err != nil {
		return [16]byte{}, err
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	var value [16]byte
	copy(value[:], raw)

	return value, nil
}

// claimLinkedRequisition claims the state and returns it with its requisition, which is linked and
// has at least one account.
func (s *Service) claimLinkedRequisition(ctx context.Context, stateValue string) (banking.ClaimedState, Requisition, error) {
	claimed, err := s.claimAuthorizationState(ctx, stateValue)
	if err != nil {
		return banking.ClaimedState{}, Requisition{}, err
	}
	if claimed.RequisitionID == "" {
		return banking.ClaimedState{}, Requisition{}, ErrInvalidAuthorization
	}
	requisition, err := s.verifiedRequisition(ctx, claimed)
	if err != nil {
		s.cleanup(func(ctx context.Context) error { return s.client.DeleteRequisition(ctx, claimed.RequisitionID) })
		return banking.ClaimedState{}, Requisition{}, err
	}

	return claimed, requisition, nil
}

func (s *Service) verifiedRequisition(ctx context.Context, claimed banking.ClaimedState) (Requisition, error) {
	requisition, err := s.client.Requisition(ctx, claimed.RequisitionID)
	if err != nil {
		return Requisition{}, err
	}
	if requisition.InstitutionID != claimed.InstitutionID {
		return Requisition{}, ErrMalformedResponse
	}
	if requisition.Status != statusLinked {
		return Requisition{}, ErrNotLinked
	}
	if len(requisition.Accounts) == 0 {
		return Requisition{}, ErrNoAccounts
	}

	return requisition, nil
}

// errStateUnclaimed is the invalid-authorization error for a callback that spent no state: it
// supplied none in a usable form, or one that was never issued, has expired, or was already used.
// It matches ErrInvalidAuthorization, and also banking.ErrStateNotClaimable, which is how the
// callback page knows the journey's bank round trip is still open (review F-08).
var errStateUnclaimed = fmt.Errorf("%w: %w", ErrInvalidAuthorization, banking.ErrStateNotClaimable)

func (s *Service) claimAuthorizationState(ctx context.Context, stateValue string) (banking.ClaimedState, error) {
	decoded, err := decodeToken(stateValue, stateBytes)
	if err != nil {
		return banking.ClaimedState{}, errStateUnclaimed
	}
	claimed, err := banking.ClaimState(ctx, s.database, providerGoCardless, tokenDigest(decoded), s.now().UTC())
	if errors.Is(err, banking.ErrStateNotClaimable) {
		return banking.ClaimedState{}, errStateUnclaimed
	}

	return claimed, err
}
