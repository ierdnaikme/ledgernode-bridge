package banking

import (
	"errors"
	"testing"
)

func TestNewBalanceAcceptsOnlyWhatThePhoneAccepts(t *testing.T) {
	t.Parallel()
	good, err := NewBalance("1234.56", "credit", "EUR", "2026-04-09", "EUR")
	if err != nil || good != (Balance{"1234.56", "credit", "EUR", "2026-04-09"}) {
		t.Fatalf("good balance = %+v, %v", good, err)
	}
	signed, err := NewBalance("-87.10", "", "EUR", "2024-02-29", "EUR")
	if err != nil || signed.Amount != "87.10" || signed.CreditDebit != "debit" {
		t.Fatalf("a minus sign must become an unsigned debit: %+v, %v", signed, err)
	}
	if plain, err := NewBalance("5", "", "EUR", "2026-04-09", "EUR"); err != nil || plain.CreditDebit != "credit" {
		t.Fatalf("no sign and no indication is credit: %+v, %v", plain, err)
	}
	if both, err := NewBalance("-5.00", "debit", "EUR", "2026-04-09", "EUR"); err != nil || both.CreditDebit != "debit" {
		t.Fatalf("minus with debit agrees: %+v, %v", both, err)
	}

	dropped := []struct {
		name                                       string
		amount, indicator, currency, date, account string
	}{
		{"minus contradicts credit", "-5.00", "credit", "EUR", "2026-04-09", "EUR"},
		{"double minus", "--5.00", "", "EUR", "2026-04-09", "EUR"},
		{"plus sign", "+5.00", "", "EUR", "2026-04-09", "EUR"},
		{"exponent", "1e3", "", "EUR", "2026-04-09", "EUR"},
		{"comma decimal", "5,00", "", "EUR", "2026-04-09", "EUR"},
		{"trailing dot", "5.", "", "EUR", "2026-04-09", "EUR"},
		{"leading dot", ".5", "", "EUR", "2026-04-09", "EUR"},
		{"empty", "", "", "EUR", "2026-04-09", "EUR"},
		{"only a minus", "-", "", "EUR", "2026-04-09", "EUR"},
		{"too long", "123456789012345678901234567890123", "", "EUR", "2026-04-09", "EUR"},
		{"lowercase currency", "5.00", "", "eur", "2026-04-09", "eur"},
		{"currency differs from the account", "5.00", "", "USD", "2026-04-09", "EUR"},
		{"empty currency", "5.00", "", "", "2026-04-09", ""},
		{"impossible date", "5.00", "", "EUR", "2026-02-31", "EUR"},
		{"month 13", "5.00", "", "EUR", "2026-13-01", "EUR"},
		{"unpadded date", "5.00", "", "EUR", "2026-4-9", "EUR"},
		{"no date", "5.00", "", "EUR", "", "EUR"},
		{"timestamp instead of a date", "5.00", "", "EUR", "2026-04-09T10:00:00Z", "EUR"},
		{"unknown indication", "5.00", "both", "EUR", "2026-04-09", "EUR"},
	}
	for _, c := range dropped {
		if _, err := NewBalance(c.amount, c.indicator, c.currency, c.date, c.account); !errors.Is(err, ErrUnusableBalance) {
			t.Errorf("%s: err = %v, want ErrUnusableBalance", c.name, err)
		}
	}
	if FailureClass(ErrUnusableBalance) != "unusable_balance" {
		t.Fatal("the unusable-balance class is not coarse and named")
	}
}
