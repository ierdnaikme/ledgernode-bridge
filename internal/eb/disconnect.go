package eb

import (
	"context"
	"net/http"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

// revoker adapts the client to the provider-neutral lifecycle.
type revoker struct{ client *Client }

func (r revoker) Revoke(ctx context.Context, sessionID string) error {
	return r.client.DeleteSession(ctx, sessionID)
}

// DeleteSession asks Enable Banking to revoke one authorization. Some banks do not implement
// revocation, so callers may continue with local disconnect after an error.
func (c *Client) DeleteSession(ctx context.Context, sessionID string) error {
	segment, err := banking.EscapePathSegment(sessionID)
	if err != nil {
		return err
	}
	credentials, err := c.source.Credentials(ctx)
	if err != nil {
		return err
	}

	return c.call(ctx, credentials, http.MethodDelete, "/sessions/"+segment, nil, nil, nil)
}
