package banking

import (
	"errors"

	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
)

// ErrUnusableBalance means a provider reported a booked balance that the phone could not accept.
// A balance that cannot be exported exactly is dropped, never repaired and never allowed to fail a
// fetch: the phone refuses a whole export for one malformed balance.
var ErrUnusableBalance = errors.New("the bank data provider reported a balance that cannot be exported")

// maxBalanceAmountLength matches the export schema's amount cap.
const maxBalanceAmountLength = 32

// Balance is one booked balance in the export's own terms: an unsigned decimal string and the side
// it falls on. The connector performs no monetary arithmetic.
type Balance struct {
	Amount        string
	CreditDebit   string
	Currency      string
	ReferenceDate string
}

// NewBalance builds a Balance from a provider's amount, which may carry a leading minus sign, and
// its optional credit/debit indication ("credit", "debit" or "" when the provider gave none). A
// minus sign means debit; a minus contradicting an explicit credit indication is unusable. It
// applies the phone's rules at the source, so a stored balance is always an exportable one: the
// amount pattern, an upper-case currency equal to the account's, and a real calendar date.
func NewBalance(rawAmount, indicator, currency, referenceDate, accountCurrency string) (Balance, error) {
	amount := rawAmount
	negative := false
	if len(amount) > 0 && amount[0] == '-' {
		negative = true
		amount = amount[1:]
	}
	side := indicator
	switch {
	case side == "" && negative, side == "debit" && negative:
		side = "debit"
	case side == "" && !negative:
		side = "credit"
	case negative: // an explicit credit with a minus sign
		return Balance{}, ErrUnusableBalance
	}
	balance := Balance{Amount: amount, CreditDebit: side, Currency: currency, ReferenceDate: referenceDate}
	if !balance.Valid(accountCurrency) {
		return Balance{}, ErrUnusableBalance
	}

	return balance, nil
}

// Valid reports whether the balance meets every rule the phone enforces on an exported balance.
func (b Balance) Valid(accountCurrency string) bool {
	return validBalanceAmount(b.Amount) &&
		(b.CreditDebit == "credit" || b.CreditDebit == "debit") &&
		ValidCurrency(b.Currency) && b.Currency == accountCurrency &&
		realDate(b.ReferenceDate)
}

func validBalanceAmount(value string) bool {
	if value == "" || len(value) > maxBalanceAmountLength {
		return false
	}
	digits, decimals, dots := 0, 0, 0
	for _, character := range []byte(value) {
		switch {
		case character >= '0' && character <= '9':
			if dots == 1 {
				decimals++
			} else {
				digits++
			}
		case character == '.':
			dots++
			if dots > 1 || digits == 0 {
				return false
			}
		default:
			return false
		}
	}

	return digits > 0 && (dots == 0 || decimals > 0)
}

func realDate(value string) bool { return envelope.ValidLocalDate(value) }
