package eb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

// AuthorizationStart carries the bank URL the admin browser opens next. The one-use state lives
// only in connector state; it is never rendered. StateDigest names it, so the admin session that
// started the authorization can hold it.
type AuthorizationStart struct {
	URL         string
	BankName    string
	Country     string
	AccessType  string
	Renewal     bool
	ExpiresAt   time.Time
	StateDigest [32]byte
}

// StateDigest is the digest a callback's state is held under, or false for a value no
// authorization could have started with.
func StateDigest(state string) ([32]byte, bool) {
	raw, err := decodeToken(state, stateBytes)
	if err != nil {
		return [32]byte{}, false
	}
	return tokenDigest(raw), true
}

// AuthorizationResult summarizes a completed callback for the constant success page. It carries
// counts only — never an account name, IBAN, or balance.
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

// Banks returns the live ASPSP catalog for the admin picker.
func (s *Service) Banks(ctx context.Context, country string) ([]Bank, error) {
	return s.client.Banks(ctx, country)
}

// authorizationTimeout bounds starting or completing an authorization (two provider calls each),
// under the server's 30-second WriteTimeout. Each provider call has its own, longer client
// timeout, so without this budget two slow calls would outlast the response window while the
// shared lifecycle lock is held.
const authorizationTimeout = 25 * time.Second

// StartAuthorization validates the chosen bank against the live catalog, records a one-use state,
// and asks Enable Banking for the authorization URL. `connectionID` renews an existing connection.
func (s *Service) StartAuthorization(ctx context.Context, bankName, country, connectionID string) (AuthorizationStart, error) {
	ctx, cancel := context.WithTimeout(ctx, authorizationTimeout)
	defer cancel()
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()

	return s.startAuthorization(ctx, bankName, country, connectionID)
}

func (s *Service) startAuthorization(ctx context.Context, bankName, country, connectionID string) (AuthorizationStart, error) {
	callbackURL, err := s.CallbackURL(ctx)
	if err != nil {
		return AuthorizationStart{}, err
	}
	bankName = strings.TrimSpace(bankName)
	country = strings.ToUpper(strings.TrimSpace(country))
	if bankName == "" || !banking.ValidText(bankName, 128) || !banking.ValidCountry(country) {
		return AuthorizationStart{}, ErrUnknownBank
	}
	bank, err := s.lookupBank(ctx, bankName, country)
	if err != nil {
		return AuthorizationStart{}, err
	}
	var connection *[16]byte
	if connectionID != "" {
		identifier, err := s.renewalTarget(ctx, connectionID, bankName, country)
		if err != nil {
			return AuthorizationStart{}, err
		}
		connection = &identifier
	}
	now := s.now().UTC()
	validUntil := now.Add(s.consentFallback)
	if bank.MaximumConsentValidity != nil && *bank.MaximumConsentValidity > 0 {
		validUntil = now.Add(time.Duration(*bank.MaximumConsentValidity) * time.Second)
	}
	accessType, err := bank.AccessType()
	if err != nil {
		return AuthorizationStart{}, err
	}
	stateValue, err := s.randomBytes(stateBytes)
	if err != nil {
		return AuthorizationStart{}, err
	}
	expiresAt := now.Add(s.authTTL)
	digest := tokenDigest(stateValue)
	if err := banking.StoreState(ctx, s.database, banking.StateWrite{
		Provider:   providerEnableBanking,
		Digest:     digest,
		BankName:   bankName,
		Country:    country,
		Connection: connection,
		ValidUntil: validUntil,
	}, now, expiresAt); err != nil {
		return AuthorizationStart{}, err
	}
	authorizationURL, err := s.client.authorize(ctx, authorizationRequest{
		Access:      authorizationAccess{ValidUntil: validUntil.Format(time.RFC3339)},
		ASPSP:       authorizationASPSP{Name: bankName, Country: country},
		State:       encodeToken(stateValue),
		RedirectURL: callbackURL,
		PSUType:     accessType,
	})
	if err != nil {
		banking.FailState(ctx, s.database, digest, "request", s.now().UTC())
		return AuthorizationStart{}, err
	}

	return AuthorizationStart{
		URL:         authorizationURL,
		BankName:    bankName,
		Country:     country,
		AccessType:  accessType,
		Renewal:     connection != nil,
		ExpiresAt:   expiresAt,
		StateDigest: digest,
	}, nil
}

func (s *Service) lookupBank(ctx context.Context, bankName, country string) (Bank, error) {
	banks, err := s.client.Banks(ctx, country)
	if err != nil {
		return Bank{}, err
	}
	for _, bank := range banks {
		if bank.Name == bankName && bank.Country == country {
			return bank, nil
		}
	}

	return Bank{}, ErrUnknownBank
}

func (s *Service) renewalTarget(ctx context.Context, connectionID, bankName, country string) ([16]byte, error) {
	identifier, err := parseUUID(connectionID)
	if err != nil {
		return [16]byte{}, err
	}
	var storedName, storedCountry string
	err = s.database.QueryRowContext(ctx,
		"SELECT aspsp_name, aspsp_country FROM bank_connections WHERE id = ? AND provider = 'enable_banking'",
		identifier[:],
	).Scan(&storedName, &storedCountry)
	if errors.Is(err, sql.ErrNoRows) {
		return [16]byte{}, ErrConnectionNotFound
	}
	if err != nil {
		return [16]byte{}, fmt.Errorf("read bank connection: %w", err)
	}
	if storedName != bankName || storedCountry != country {
		return [16]byte{}, ErrConnectionNotFound
	}

	return identifier, nil
}

// CompleteAuthorization consumes the callback state, exchanges the code, and reconciles accounts.
// The state is burned before the exchange so a replayed or concurrent callback cannot reuse it.
func (s *Service) CompleteAuthorization(ctx context.Context, stateValue, code string) (AuthorizationResult, error) {
	ctx, cancel := context.WithTimeout(ctx, authorizationTimeout)
	defer cancel()
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()

	return s.completeAuthorization(ctx, stateValue, code)
}

func (s *Service) completeAuthorization(ctx context.Context, stateValue, code string) (AuthorizationResult, error) {
	claimed, err := s.claimAuthorizationState(ctx, stateValue)
	if err != nil {
		return AuthorizationResult{}, err
	}
	// The state is spent before the code is judged. A redirect that carries this journey's state but
	// no usable code is the bank reporting that authorization did not happen, so the round trip is
	// over and the state must not stay claimable.
	if code == "" || len(code) > maxAuthorizationCode || !banking.ValidText(code, maxAuthorizationCode) {
		return AuthorizationResult{}, ErrInvalidAuthorization
	}
	session, err := s.client.CreateSession(ctx, code)
	if err != nil {
		return AuthorizationResult{}, err
	}
	validUntil := claimed.ValidUntil
	if parsed, parseErr := time.Parse(time.RFC3339, session.Access.ValidUntil); parseErr == nil {
		validUntil = parsed.UTC()
	}

	return s.persistAuthorization(ctx, claimed, session, validUntil)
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
	claimed, err := banking.ClaimState(ctx, s.database, providerEnableBanking, tokenDigest(decoded), s.now().UTC())
	if errors.Is(err, banking.ErrStateNotClaimable) {
		return banking.ClaimedState{}, errStateUnclaimed
	}

	return claimed, err
}
