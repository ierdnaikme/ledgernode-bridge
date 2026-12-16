package eb

import (
	"context"
	"fmt"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

// providerEnableBanking is the provider value stored on every Enable Banking connection.
const providerEnableBanking = "enable_banking"

func (s *Service) persistAuthorization(
	ctx context.Context,
	claimed banking.ClaimedState,
	session Session,
	validUntil time.Time,
) (AuthorizationResult, error) {
	if err := ensureUniqueAccountUIDs(session.Accounts); err != nil {
		return AuthorizationResult{}, err
	}
	now := s.now().UTC()
	transaction, err := s.database.BeginTx(ctx, nil)
	if err != nil {
		return AuthorizationResult{}, fmt.Errorf("begin authorization persistence: %w", err)
	}
	defer func() { _ = transaction.Rollback() }()
	connectionID, _, err := banking.UpsertConnection(ctx, transaction, banking.ConnectionWrite{
		Provider:   providerEnableBanking,
		Renewal:    claimed.Connection,
		SessionID:  session.SessionID,
		BankName:   claimed.BankName,
		Country:    claimed.Country,
		ValidUntil: validUntil,
	}, now, s.randomUUID)
	if err != nil {
		return AuthorizationResult{}, err
	}
	incoming := make([]banking.Account, 0, len(session.Accounts))
	for _, account := range session.Accounts {
		incoming = append(incoming, account.neutral())
	}
	outcome, err := banking.PersistAccounts(ctx, transaction, connectionID, incoming, now, s.randomUUID)
	if err != nil {
		return AuthorizationResult{}, err
	}
	if err := banking.CompleteState(ctx, transaction, claimed.Digest, now); err != nil {
		return AuthorizationResult{}, err
	}
	if err := transaction.Commit(); err != nil {
		return AuthorizationResult{}, fmt.Errorf("commit authorization persistence: %w", err)
	}
	result := AuthorizationResult{
		ConnectionID: formatUUID(connectionID),
		BankName:     claimed.BankName,
		Country:      claimed.Country,
		Accounts:     len(session.Accounts),
		Added:        outcome.Added,
		Matched:      outcome.Matched,
		NeedsReview:  outcome.NeedsReview,
		Absent:       outcome.Absent,
	}
	if !validUntil.IsZero() {
		expiry := validUntil
		result.ValidUntil = &expiry
	}

	return result, nil
}

func ensureUniqueAccountUIDs(accounts []Account) error {
	seen := make(map[string]struct{}, len(accounts))
	for _, account := range accounts {
		if _, duplicate := seen[account.UID]; duplicate {
			return ErrMalformedResponse
		}
		seen[account.UID] = struct{}{}
	}

	return nil
}
