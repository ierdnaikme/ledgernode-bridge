package gocardless

import (
	"context"
	"net/http"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

// Booked balance types (DF1): closing booked, else interim booked. Expected and available balances
// include pending items and credit lines that booked transactions cannot reconcile, so every other
// type is ignored.
const (
	balanceTypeClosingBooked = "closingBooked"
	balanceTypeInterimBooked = "interimBooked"
)

const maxBalances = 64

type balanceRecord struct {
	BalanceType   string            `json:"balanceType"`
	BalanceAmount TransactionAmount `json:"balanceAmount"`
	ReferenceDate string            `json:"referenceDate"`
	LastChange    string            `json:"lastChangeDateTime"`
}

type balancesResponse struct {
	Balances []balanceRecord `json:"balances"`
}

// Balances reads one account's latest booked balance. GoCardless limits each account's daily calls
// per endpoint, so the caller asks at most once per fetch run; ErrRateLimited and ErrUsageLimit
// come back unchanged for the caller to skip the balance. It returns nil without error when the
// bank reports no booked balance, and banking.ErrUnusableBalance when the one it reports could not
// be exported exactly.
func (c *Client) Balances(ctx context.Context, accountID, accountCurrency string) (*banking.Balance, error) {
	segment, err := banking.EscapePathSegment(accountID)
	if err != nil {
		return nil, err
	}
	var response balancesResponse
	if err := c.call(ctx, endpointAccountBalances, http.MethodGet, "/api/v2/accounts/"+segment+"/balances/", nil, nil, &response); err != nil {
		return nil, err
	}
	if len(response.Balances) > maxBalances {
		return nil, banking.ErrResponseTooLarge
	}
	record, found := selectBookedBalance(response.Balances)
	if !found {
		return nil, nil
	}
	referenceDate := record.ReferenceDate
	if referenceDate == "" && len(record.LastChange) >= 10 {
		referenceDate = record.LastChange[:10]
	}
	// GoCardless reports a signed amount and no credit/debit indication: a minus sign is a debit.
	balance, err := banking.NewBalance(
		string(record.BalanceAmount.Amount), "", record.BalanceAmount.Currency, referenceDate, accountCurrency,
	)
	if err != nil {
		return nil, err
	}

	return &balance, nil
}

// Balances fetches one account's booked balance; it satisfies fetch.GoCardlessSource.
func (s *Service) Balances(ctx context.Context, accountID, accountCurrency string) (*banking.Balance, error) {
	if err := s.refuseSandboxAccount(ctx, accountID); err != nil {
		return nil, err
	}
	return s.client.Balances(ctx, accountID, accountCurrency)
}

func selectBookedBalance(records []balanceRecord) (balanceRecord, bool) {
	for _, wanted := range []string{balanceTypeClosingBooked, balanceTypeInterimBooked} {
		for _, record := range records {
			if record.BalanceType == wanted {
				return record, true
			}
		}
	}

	return balanceRecord{}, false
}
