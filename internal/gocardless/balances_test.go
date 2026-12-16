package gocardless

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

func rec(kind, amount, extra string) string {
	return `{"balanceType":"` + kind + `","balanceAmount":{"amount":` + amount + `,"currency":"EUR"}` + extra + `}`
}

const day = `,"referenceDate":"2026-10-05"`

func balanceFrom(t *testing.T, status int, body string) (*banking.Balance, *[]string, error) {
	t.Helper()
	service, seen := institutionService(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	balance, err := service.Balances(context.Background(), "acc/1", "EUR")

	return balance, seen, err
}

func TestBalancesPreferClosingBookedThenInterimBookedAndIgnoreTheRest(t *testing.T) {
	body := `{"balances":[` + rec("expected", `"999.00"`, day) + `,` + rec("interimBooked", `"20.00"`, day) + `,` +
		rec("closingBooked", `"10.00"`, day) + `,` + rec("interimAvailable", `"5.00"`, day) + `]}`
	balance, seen, err := balanceFrom(t, 200, body)
	if err != nil || balance == nil || balance.Amount != "10.00" || balance.CreditDebit != "credit" ||
		balance.ReferenceDate != "2026-10-05" {
		t.Fatalf("closing booked must win: %+v, %v", balance, err)
	}
	if len(*seen) != 1 || !strings.HasPrefix((*seen)[0], "GET /api/v2/accounts/acc%2F1/balances/ Bearer ") {
		t.Fatalf("unexpected request %v", *seen)
	}
	interim, _, err := balanceFrom(t, 200, `{"balances":[`+rec("nonInvoiced", `"1.00"`, day)+`,`+rec("interimBooked", `"20.00"`, day)+`]}`)
	if err != nil || interim == nil || interim.Amount != "20.00" {
		t.Fatalf("interim booked is the fallback: %+v, %v", interim, err)
	}
}

func TestBalancesWithoutABookedTypeAreNoBalance(t *testing.T) {
	for _, body := range []string{
		`{"balances":[]}`,
		`{"balances":[` + rec("expected", `"1.00"`, day) + `,` + rec("interimAvailable", `"1.00"`, day) + `]}`,
	} {
		if balance, _, err := balanceFrom(t, 200, body); err != nil || balance != nil {
			t.Fatalf("no booked balance must be (nil, nil): %+v, %v", balance, err)
		}
	}
}

func TestBalancesReadSignedStringAndNumberAmounts(t *testing.T) {
	debit, _, err := balanceFrom(t, 200, `{"balances":[`+rec("closingBooked", `"-40.10"`, day)+`]}`)
	if err != nil || debit == nil || debit.CreditDebit != "debit" || debit.Amount != "40.10" {
		t.Fatalf("a minus string = %+v, %v", debit, err)
	}
	number, _, err := balanceFrom(t, 200, `{"balances":[`+rec("closingBooked", `-7.50`, day)+`]}`)
	if err != nil || number == nil || number.CreditDebit != "debit" || number.Amount != "7.50" {
		t.Fatalf("a JSON number = %+v, %v", number, err)
	}
	fallback, _, err := balanceFrom(t, 200, `{"balances":[`+rec("closingBooked", `"3.00"`, `,"lastChangeDateTime":"2026-10-04T10:11:12Z"`)+`]}`)
	if err != nil || fallback == nil || fallback.ReferenceDate != "2026-10-04" {
		t.Fatalf("reference date falls back to the change date: %+v, %v", fallback, err)
	}
}

func TestBalancesDropAnythingThePhoneWouldRefuse(t *testing.T) {
	cases := map[string]string{
		"exponent number":  rec("closingBooked", `1e3`, day),
		"comma amount":     rec("closingBooked", `"1,5"`, day),
		"empty amount":     rec("closingBooked", `""`, day),
		"null amount":      rec("closingBooked", `null`, day),
		"impossible date":  rec("closingBooked", `"1.00"`, `,"referenceDate":"2026-02-31"`),
		"no date at all":   rec("closingBooked", `"1.00"`, ``),
		"other currency":   `{"balanceType":"closingBooked","balanceAmount":{"amount":"1.00","currency":"USD"}` + day + `}`,
		"lower-case":       `{"balanceType":"closingBooked","balanceAmount":{"amount":"1.00","currency":"eur"}` + day + `}`,
		"no currency":      `{"balanceType":"closingBooked","balanceAmount":{"amount":"1.00"}` + day + `}`,
		"double minus":     rec("closingBooked", `"--1.00"`, day),
		"timestamp as day": rec("closingBooked", `"1.00"`, `,"referenceDate":"2026-10-05T10:00:00Z"`),
	}
	for name, record := range cases {
		balance, _, err := balanceFrom(t, 200, `{"balances":[`+record+`]}`)
		if balance != nil || err == nil || !errors.Is(err, banking.ErrUnusableBalance) && !errors.Is(err, banking.ErrMalformedResponse) {
			t.Errorf("%s: (%+v, %v), want an unusable or malformed rejection", name, balance, err)
		}
	}
}

func TestBalancesClassifyProviderFailuresIncludingTheLimits(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   error
	}{
		{http.StatusTooManyRequests, `{"summary":"slow down"}`, ErrRateLimited},
		{http.StatusPaymentRequired, `{}`, ErrUsageLimit},
		{http.StatusNotFound, `{}`, banking.ErrBalanceUnavailable},
		{http.StatusForbidden, `{"summary":"scope"}`, banking.ErrBalanceUnavailable},
		{http.StatusUnauthorized, `{}`, banking.ErrBalanceUnavailable},
		{http.StatusConflict, `{"status":"SUSPENDED"}`, banking.ErrBalanceUnavailable},
		{http.StatusBadGateway, `{}`, ErrBankUnavailable},
		{http.StatusOK, `{"balances":`, banking.ErrMalformedResponse},
	}
	for _, tc := range cases {
		if balance, _, err := balanceFrom(t, tc.status, tc.body); balance != nil || !errors.Is(err, tc.want) {
			t.Errorf("status %d: (%+v, %v), want %v", tc.status, balance, err, tc.want)
		}
	}
}
