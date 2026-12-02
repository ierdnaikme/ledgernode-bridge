package gocardless

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

// SandboxCountry and SandboxInstitutionID name GoCardless's synthetic bank. The catalog endpoint
// answers HTTP 400 for the sandbox country and never lists the bank, so the service reads it
// directly, and only when Config.AllowSandbox is set.
const (
	SandboxCountry       = "XX"
	SandboxInstitutionID = "SANDBOXFINANCE_SFIN0000"
)

// Institutions lists the catalog for one country in the API's own order. An entry that does not
// decode or validate is left out rather than failing the whole country; a body that is not a list,
// or one over the entry cap, is malformed.
func (c *Client) Institutions(ctx context.Context, country string) ([]Institution, error) {
	if !banking.ValidCountry(country) {
		return nil, ErrUnknownBank
	}
	query := url.Values{}
	query.Set("country", country)
	var entries []json.RawMessage
	if err := c.call(ctx, endpointInstitutions, http.MethodGet, "/api/v2/institutions/", query, nil, &entries); err != nil {
		return nil, err
	}

	return decodeInstitutions(entries)
}

// Institution reads one catalog entry. The response must describe the institution that was asked
// for: a different ID is a malformed response, never a substitute bank.
func (c *Client) Institution(ctx context.Context, id string) (Institution, error) {
	segment, err := banking.EscapePathSegment(id)
	if err != nil {
		return Institution{}, ErrUnknownBank
	}
	var institution Institution
	if err := c.call(ctx, endpointInstitution, http.MethodGet, "/api/v2/institutions/"+segment+"/", nil, nil, &institution); err != nil {
		return Institution{}, err
	}
	if err := institution.validate(); err != nil {
		return Institution{}, err
	}
	if institution.ID != id {
		return Institution{}, ErrMalformedResponse
	}

	return institution, nil
}

// Banks lists the institutions available in a country, in API order. The sandbox country lists only
// the synthetic bank and exists only when the sandbox is allowed; otherwise it is an unknown
// country, as it is for the provider's own catalog.
func (s *Service) Banks(ctx context.Context, country string) ([]Institution, error) {
	if country == SandboxCountry {
		if !s.allowSandbox {
			return nil, ErrUnknownBank
		}
		institution, err := s.client.Institution(ctx, SandboxInstitutionID)
		if err != nil {
			return nil, err
		}

		return []Institution{institution}, nil
	}

	return s.client.Institutions(ctx, country)
}

// institution reads one institution for authorization start.
func (s *Service) institution(ctx context.Context, id string) (Institution, error) {
	return s.client.Institution(ctx, id)
}
