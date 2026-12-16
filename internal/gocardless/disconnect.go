package gocardless

import (
	"context"
	"net/http"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

const providerGoCardless = "gocardless"

// revoker adapts the client to the provider-neutral lifecycle. The stored provider session ID of a
// GoCardless connection is its requisition ID.
type revoker struct{ client *Client }

func (r revoker) Revoke(ctx context.Context, requisitionID string) error {
	return r.client.DeleteRequisition(ctx, requisitionID)
}

// DeleteRequisition deletes one requisition, which also deletes its agreements. HTTP 200 and 404
// return nil: the consent is gone either way. Any other outcome is an error, so callers must treat
// it as unconfirmed revocation while still continuing the local disconnect.
func (c *Client) DeleteRequisition(ctx context.Context, requisitionID string) error {
	segment, err := banking.EscapePathSegment(requisitionID)
	if err != nil {
		return err
	}

	return c.call(ctx, endpointRequisitionDelete, http.MethodDelete, "/api/v2/requisitions/"+segment+"/", nil, nil, nil)
}

// Revoke implements banking.Revoker for callers holding the Service.
func (s *Service) Revoke(ctx context.Context, requisitionID string) error {
	return s.client.DeleteRequisition(ctx, requisitionID)
}
