package eb

import (
	"context"
	"net/http"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

// Booked balance types (DF1): closing booked, else interim booked. Available and expected balances
// include pending items and credit lines that booked transactions cannot reconcile, so every other
// type is ignored.
const (
	balanceTypeClosingBooked = "CLBD"
	balanceTypeInterimBooked = "ITBD"
)

const maxBalances = 64

type balancesResponse struct {
	Balances []balanceRecord `json:"balances"`
}

type balanceRecord struct {
	BalanceType   string `json:"balance_type"`
	BalanceAmount struct {
		Amount   string `json:"amount"`
		Currency string `json:"currency"`
	} `json:"balance_amount"`
	CreditDebitIndicator string `json:"credit_debit_indicator"`
	ReferenceDate        string `json:"reference_date"`
	LastChangeDateTime   string `json:"last_change_date_time"`
}

// Balances fetches one account's latest booked balance. It returns nil without error when the
// bank reports no booked balance, and banking.ErrUnusableBalance when the one it reports could not
// be exported exactly (callers drop the balance and carry on). Like transactions it sends no PSU
// header, since it is unattended background traffic.
func (s *Service) Balances(ctx context.Context, accountUID, accountCurrency string) (*banking.Balance, error) {
	return s.client.Balances(ctx, accountUID, accountCurrency)
}

func (c *Client) Balances(ctx context.Context, accountUID, accountCurrency string) (*banking.Balance, error) {
	credentials, err := c.source.Credentials(ctx)
	if err != nil {
		return nil, err
	}
	segment, err := banking.EscapePathSegment(accountUID)
	if err != nil {
		return nil, err
	}
	var response balancesResponse
	if err := c.call(ctx, credentials, http.MethodGet, "/accounts/"+segment+"/balances", nil, nil, &response); err != nil {
		return nil, err
	}
	if len(response.Balances) > maxBalances {
		return nil, banking.ErrResponseTooLarge
	}
	record, found := selectBookedBalance(response.Balances)
	if !found {
		return nil, nil
	}
	indicator := ""
	switch record.CreditDebitIndicator {
	case "CRDT":
		indicator = "credit"
	case "DBIT":
		indicator = "debit"
	case "":
	default:
		return nil, banking.ErrUnusableBalance
	}
	referenceDate := record.ReferenceDate
	if referenceDate == "" && len(record.LastChangeDateTime) >= 10 {
		// The bank gave no reference date; the day it last changed the balance is the next best
		// statement of when the figure was true.
		referenceDate = record.LastChangeDateTime[:10]
	}
	balance, err := banking.NewBalance(
		record.BalanceAmount.Amount, indicator, record.BalanceAmount.Currency, referenceDate, accountCurrency,
	)
	if err != nil {
		return nil, err
	}

	return &balance, nil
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
