package eb

import (
	"context"
	"net/http"
	"net/url"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

// SessionDetails reports the current status of an authorization session and its stable account
// identities. It never leaves the connector; consent state has no phone-facing surface.
type SessionDetails struct {
	Status   string    `json:"status"`
	Accounts []string  `json:"accounts"`
	Data     []Account `json:"accounts_data"`
}

func (c *Client) SessionDetails(ctx context.Context, sessionID string) (SessionDetails, error) {
	credentials, err := c.source.Credentials(ctx)
	if err != nil {
		return SessionDetails{}, err
	}
	segment, err := banking.EscapePathSegment(sessionID)
	if err != nil {
		return SessionDetails{}, err
	}
	var details SessionDetails
	if err := c.call(ctx, credentials, http.MethodGet, "/sessions/"+segment, nil, nil, &details); err != nil {
		return SessionDetails{}, err
	}
	normalizeAccountMetadata(details.Data)
	if !banking.ValidText(details.Status, 64) || len(details.Accounts) > maxAccounts ||
		len(details.Data) > maxAccounts {
		return SessionDetails{}, ErrMalformedResponse
	}
	for _, account := range details.Data {
		if err := account.validate(); err != nil {
			return SessionDetails{}, err
		}
	}

	return details, nil
}

// Transactions fetches one account's entries for the requested window. All v1 fetches are
// unattended background traffic, so no PSU header travels with them.
func (s *Service) Transactions(ctx context.Context, accountUID, dateFrom, dateTo string) ([]Transaction, error) {
	return s.client.Transactions(ctx, accountUID, dateFrom, dateTo)
}

// Transactions follows `continuation_key` pagination to exhaustion under hard page, record, and
// per-response byte caps. Dates are `YYYY-MM-DD`; an empty value omits the bound.
func (c *Client) Transactions(ctx context.Context, accountUID, dateFrom, dateTo string) ([]Transaction, error) {
	credentials, err := c.source.Credentials(ctx)
	if err != nil {
		return nil, err
	}
	segment, err := banking.EscapePathSegment(accountUID)
	if err != nil {
		return nil, err
	}
	path := "/accounts/" + segment + "/transactions"
	collected := make([]Transaction, 0, 64)
	followed := make(map[string]struct{})
	continuation := ""
	total := 0
	for page := 1; ; page++ {
		if page > maxTransactionPages {
			return nil, ErrResponseTooLarge
		}
		query := url.Values{}
		if dateFrom != "" {
			query.Set("date_from", dateFrom)
		}
		if dateTo != "" {
			query.Set("date_to", dateTo)
		}
		if continuation != "" {
			query.Set("continuation_key", continuation)
		}
		var response transactionsPage
		size, err := c.callCounted(ctx, credentials, http.MethodGet, path, query, nil, &response)
		if err != nil {
			return nil, err
		}
		// Every page's rows stay referenced until the last page arrives, and row content is judged
		// only at normalization, so the pages together need a bound of their own (review F-22).
		total += size
		if total > maxTransactionBytes {
			return nil, ErrResponseTooLarge
		}
		if len(collected)+len(response.Transactions) > maxTransactions {
			return nil, ErrResponseTooLarge
		}
		// Rows are carried through as reported. Per-row content is judged during normalization,
		// where a row that cannot be represented is counted and surfaced; rejecting the page here
		// would throw away every good row because of one bad one, and one unusual row would stop
		// an account importing anything, ever. Memory stays bounded by the response, total-byte,
		// record, and page caps above.
		collected = append(collected, response.Transactions...)
		if response.ContinuationKey == "" {
			return collected, nil
		}
		if !banking.ValidText(response.ContinuationKey, maxContinuationKey) {
			return nil, ErrMalformedResponse
		}
		if _, repeated := followed[response.ContinuationKey]; repeated {
			return nil, ErrMalformedResponse
		}
		followed[response.ContinuationKey] = struct{}{}
		continuation = response.ContinuationKey
	}
}
