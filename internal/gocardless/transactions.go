package gocardless

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

const dateLayout = "2006-01-02"

// Transactions reads one account's entries for the inclusive window. The endpoint is unpaginated,
// so one response carries the whole window under the response-size and row caps. Dates are
// `YYYY-MM-DD`; an empty value omits the bound. All v1 fetches are unattended background traffic.
func (c *Client) Transactions(ctx context.Context, accountID, dateFrom, dateTo string) (Transactions, error) {
	segment, err := banking.EscapePathSegment(accountID)
	if err != nil {
		return Transactions{}, err
	}
	query := url.Values{}
	for name, value := range map[string]string{"date_from": dateFrom, "date_to": dateTo} {
		if value == "" {
			continue
		}
		if parsed, err := time.Parse(dateLayout, value); err != nil || parsed.Format(dateLayout) != value {
			return Transactions{}, banking.ErrMalformedResponse
		}
		query.Set(name, value)
	}
	var transactions Transactions
	if err := c.call(ctx, endpointAccountTransactions, http.MethodGet, "/api/v2/accounts/"+segment+"/transactions/", query, nil, &transactions); err != nil {
		return Transactions{}, err
	}
	if err := transactions.validate(); err != nil {
		return Transactions{}, err
	}

	return transactions, nil
}

// Transactions fetches one account's entries; it satisfies fetch.GoCardlessSource.
func (s *Service) Transactions(ctx context.Context, accountID, dateFrom, dateTo string) (Transactions, error) {
	if err := s.refuseSandboxAccount(ctx, accountID); err != nil {
		return Transactions{}, err
	}
	return s.client.Transactions(ctx, accountID, dateFrom, dateTo)
}

// refuseSandboxAccount stops a fetch from a sandbox connection made while LNB_GOCARDLESS_SANDBOX was
// on, once it is off: the setting governs fetching too, not only connecting. It reports
// banking.ErrNotConfigured, the attempt's class until the setting returns or the bank is removed.
func (s *Service) refuseSandboxAccount(ctx context.Context, accountID string) error {
	if s.allowSandbox || s.database == nil { // nil: a client-only service, which holds no connection
		return nil
	}
	var n int
	err := s.database.QueryRowContext(ctx, `
		SELECT count(*) FROM bank_accounts a JOIN bank_connections c ON c.id = a.connection_id
		WHERE a.eb_account_uid = ? AND c.provider = 'gocardless' AND c.institution_id = ?`,
		accountID, SandboxInstitutionID).Scan(&n)
	if err != nil {
		return fmt.Errorf("read the account's bank: %w", err)
	}
	if n > 0 {
		return banking.ErrNotConfigured
	}
	return nil
}
