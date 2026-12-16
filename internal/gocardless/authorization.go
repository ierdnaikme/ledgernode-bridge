package gocardless

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
)

const (
	callbackPathPrefix = "/gc/callback/"
	stateBytes         = 32
	// defaultAccessDays applies when the institution states no maximum access period.
	defaultAccessDays = 90
	// defaultHistoricalDays applies when the institution states no transaction history length.
	defaultHistoricalDays = 90
	minAgreementDays      = 1
	// cleanupTimeout bounds a best-effort deletion; it runs in the background on a context that
	// outlives the request.
	cleanupTimeout = 5 * time.Second
	// startTimeout bounds starting an authorization (institution read, agreement, requisition),
	// under the server's 30-second WriteTimeout. Each provider call has its own, longer client
	// timeout, so without this budget three slow calls would outlast the response window while the
	// shared lifecycle lock is held.
	startTimeout = 25 * time.Second
)

// accessScope is always the full set: some institutions reject partial scopes.
var accessScope = []string{"balances", "details", "transactions"}

// AuthorizationStart carries the bank URL the admin browser opens next. The one-use state lives
// only in connector state; it is never rendered.
type AuthorizationStart struct {
	URL       string
	BankName  string
	Country   string
	Renewal   bool
	ExpiresAt time.Time
	// StateDigest names the one-use state, so the admin session that started the authorization can
	// hold it; the state itself is never rendered.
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

// CreateAgreement creates an end user agreement for one institution.
func (c *Client) CreateAgreement(ctx context.Context, request agreementRequest) (Agreement, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return Agreement{}, ErrMalformedResponse
	}
	var agreement Agreement
	if err := c.call(ctx, endpointAgreementCreate, http.MethodPost, "/api/v2/agreements/enduser/", nil, body, &agreement); err != nil {
		return Agreement{}, err
	}
	if err := agreement.validate(); err != nil {
		return Agreement{}, err
	}

	return agreement, nil
}

// DeleteAgreement deletes an agreement that never received its requisition. HTTP 200 and 404 both
// return nil.
func (c *Client) DeleteAgreement(ctx context.Context, agreementID string) error {
	segment, err := banking.EscapePathSegment(agreementID)
	if err != nil {
		return err
	}

	return c.call(ctx, endpointAgreementDelete, http.MethodDelete, "/api/v2/agreements/enduser/"+segment+"/", nil, nil, nil)
}

// CreateRequisition creates the authorization that links the agreement to the redirect.
func (c *Client) CreateRequisition(ctx context.Context, request requisitionRequest) (Requisition, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return Requisition{}, ErrMalformedResponse
	}
	var requisition Requisition
	if err := c.call(ctx, endpointRequisitionCreate, http.MethodPost, "/api/v2/requisitions/", nil, body, &requisition); err != nil {
		return Requisition{}, err
	}
	if err := requisition.validate(); err != nil {
		return Requisition{}, err
	}

	return requisition, nil
}

// validAuthorizationLink requires an https URL with a host. The admin browser is sent there, so
// anything else is never followed.
func validAuthorizationLink(link string) bool {
	parsed, err := url.Parse(link)

	return err == nil && parsed.Scheme == "https" && parsed.Hostname() != ""
}

// grantedDays reads an institution day count and clamps it to the range the API accepts.
func grantedDays(days flexibleInt, fallback int) int {
	value, present := days.Value()
	if !present {
		value = int64(fallback)
	}
	if value < minAgreementDays {
		value = minAgreementDays
	}
	if value > maxAgreementDays {
		value = maxAgreementDays
	}

	return int(value)
}

// callbackURL is the redirect GoCardless sends the browser to; the one-use state is its last path
// segment.
func (s *Service) callbackURL(ctx context.Context, stateValue string) (string, error) {
	if s.callbackBase != "" {
		return s.callbackBase + callbackPathPrefix + stateValue, nil
	}
	baseURL, err := state.GetSetting(ctx, s.database, state.ConnectorBaseURLKey)
	if err != nil {
		return "", fmt.Errorf("read connector base URL: %w", err)
	}
	if baseURL == "" {
		return "", ErrBaseURLRequired
	}

	return baseURL + callbackPathPrefix + stateValue, nil
}

func (s *Service) randomBytes(size int) ([]byte, error) {
	value := make([]byte, size)
	if _, err := io.ReadFull(s.random, value); err != nil {
		return nil, fmt.Errorf("generate GoCardless randomness: %w", err)
	}

	return value, nil
}

func encodeToken(value []byte) string {
	return base64.RawURLEncoding.EncodeToString(value)
}

// decodeToken accepts only the canonical unpadded base64url encoding of exactly size bytes, so one
// state value has one spelling.
func decodeToken(value string, size int) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != size || encodeToken(decoded) != value {
		return nil, ErrInvalidAuthorization
	}

	return decoded, nil
}

func tokenDigest(value []byte) [32]byte {
	return sha256.Sum256(value)
}

// renewalTarget requires a GoCardless connection for the same institution.
func (s *Service) renewalTarget(ctx context.Context, connectionID, institutionID string) ([16]byte, error) {
	identifier, err := envelope.ParseUUID(connectionID)
	if err != nil {
		return [16]byte{}, ErrConnectionNotFound
	}
	var stored sql.NullString
	err = s.database.QueryRowContext(ctx,
		"SELECT institution_id FROM bank_connections WHERE id = ? AND provider = 'gocardless'",
		identifier[:],
	).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return [16]byte{}, ErrConnectionNotFound
	}
	if err != nil {
		return [16]byte{}, fmt.Errorf("read bank connection: %w", err)
	}
	if stored.String != institutionID {
		return [16]byte{}, ErrConnectionNotFound
	}

	return identifier, nil
}

// StartAuthorization validates the chosen institution, records a one-use state, and asks
// GoCardless for the authorization link. `connectionID` renews an existing connection.
func (s *Service) StartAuthorization(ctx context.Context, institutionID, country, connectionID string) (AuthorizationStart, error) {
	ctx, cancel := context.WithTimeout(ctx, s.startTimeout)
	defer cancel()
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()

	return s.startAuthorization(ctx, institutionID, country, connectionID)
}

func (s *Service) startAuthorization(ctx context.Context, institutionID, country, connectionID string) (AuthorizationStart, error) {
	if _, err := s.callbackURL(ctx, ""); err != nil {
		return AuthorizationStart{}, err
	}
	if institutionID == "" || !banking.ValidText(institutionID, 128) || !banking.ValidCountry(country) {
		return AuthorizationStart{}, ErrUnknownBank
	}
	// The picker never lists the sandbox bank unless it is allowed, but a crafted request or a
	// renewal of a stored sandbox connection names it directly, so the gate sits here too.
	if institutionID == SandboxInstitutionID && !s.allowSandbox {
		return AuthorizationStart{}, ErrUnknownBank
	}
	institution, err := s.institution(ctx, institutionID)
	if err != nil {
		return AuthorizationStart{}, err
	}
	listed := false
	for _, candidate := range institution.Countries {
		if candidate == country {
			listed = true
		}
	}
	if !listed {
		return AuthorizationStart{}, ErrUnknownBank
	}
	var connection *[16]byte
	if connectionID != "" {
		identifier, err := s.renewalTarget(ctx, connectionID, institutionID)
		if err != nil {
			return AuthorizationStart{}, err
		}
		connection = &identifier
	}
	historicalDays := grantedDays(institution.TransactionTotalDays, defaultHistoricalDays)
	accessDays := grantedDays(institution.MaxAccessValidDays, defaultAccessDays)
	now := s.now().UTC()
	expiresAt := now.Add(s.authTTL)
	stateValue, err := s.randomBytes(stateBytes)
	if err != nil {
		return AuthorizationStart{}, err
	}
	encoded := encodeToken(stateValue)
	redirect, err := s.callbackURL(ctx, encoded)
	if err != nil {
		return AuthorizationStart{}, err
	}
	digest := tokenDigest(stateValue)
	if err := banking.StoreState(ctx, s.database, banking.StateWrite{
		Provider:          providerGoCardless,
		Digest:            digest,
		BankName:          institution.Name,
		Country:           country,
		InstitutionID:     institutionID,
		MaxHistoricalDays: &historicalDays,
		Connection:        connection,
		ValidUntil:        now.AddDate(0, 0, accessDays),
	}, now, expiresAt); err != nil {
		return AuthorizationStart{}, err
	}
	link, err := s.createRequisition(ctx, institutionID, redirect, historicalDays, accessDays, now, digest)
	if err != nil {
		// The budget may be the very thing that ran out, so the state is burned on a context that
		// survives it.
		banking.FailState(context.WithoutCancel(ctx), s.database, digest, "request", s.now().UTC())
		return AuthorizationStart{}, err
	}

	return AuthorizationStart{
		URL:         link,
		BankName:    institution.Name,
		Country:     country,
		Renewal:     connection != nil,
		ExpiresAt:   expiresAt,
		StateDigest: digest,
	}, nil
}

// createRequisition creates the agreement and the requisition, records the requisition on the
// pending state, and returns the link. Whatever it created is deleted again on failure: the
// agreement alone when no requisition exists, the requisition (which takes its agreement with it)
// otherwise. The state is stored with the requested history and access days; the agreement may
// grant fewer, so what it granted replaces them when the requisition is recorded, and expiry is
// counted from the same now the state was stored with.
func (s *Service) createRequisition(
	ctx context.Context,
	institutionID, redirect string,
	historicalDays, accessDays int,
	now time.Time,
	digest [32]byte,
) (string, error) {
	agreement, err := s.client.CreateAgreement(ctx, agreementRequest{
		InstitutionID:     institutionID,
		MaxHistoricalDays: historicalDays,
		AccessValidDays:   accessDays,
		AccessScope:       accessScope,
	})
	if err != nil {
		return "", err
	}
	if agreement.InstitutionID != institutionID {
		s.cleanup(func(ctx context.Context) error { return s.client.DeleteAgreement(ctx, agreement.ID) })
		return "", ErrMalformedResponse
	}
	requisition, err := s.client.CreateRequisition(ctx, requisitionRequest{
		Redirect:      redirect,
		InstitutionID: institutionID,
		Agreement:     agreement.ID,
	})
	if err != nil {
		s.cleanup(func(ctx context.Context) error { return s.client.DeleteAgreement(ctx, agreement.ID) })
		return "", err
	}
	if !validAuthorizationLink(requisition.Link) {
		s.cleanup(func(ctx context.Context) error { return s.client.DeleteRequisition(ctx, requisition.ID) })
		return "", ErrMalformedResponse
	}
	// Recorded before the user can reach the callback, so a completion that fails can still find
	// and delete the requisition.
	grantedHistory := min(historicalDays, agreement.MaxHistoricalDays)
	grantedAccess := min(accessDays, agreement.AccessValidDays)
	if err := banking.SetRequisition(
		ctx, s.database, digest, requisition.ID, grantedHistory, now.AddDate(0, 0, grantedAccess),
	); err != nil {
		s.cleanup(func(ctx context.Context) error { return s.client.DeleteRequisition(ctx, requisition.ID) })
		return "", err
	}

	return requisition.Link, nil
}

// cleanup starts one best-effort deletion in the background, so a slow provider can never push the
// response past the server's write timeout. It outlives a cancelled request on its own bounded
// context, and Wait lets a reseal or a test see it finish. Its outcome is ignored: the consent is
// only an unused pending authorization at the bank, and it lapses by itself.
func (s *Service) cleanup(remove func(context.Context) error) {
	s.background.Add(1)
	go func() {
		defer s.background.Done()
		ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
		defer cancel()
		_ = remove(ctx)
	}()
}
