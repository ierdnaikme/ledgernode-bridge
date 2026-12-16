package eb

import (
	"context"
	"errors"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

const balancesPath = "/accounts/acc-1/balances"

func fetchBalance(t *testing.T, body string) (*banking.Balance, *mockEnableBanking, error) {
	t.Helper()
	mock := newMockEnableBanking(t)
	service, _, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)
	mock.respond(balancesPath, body)
	balance, err := service.client.Balances(context.Background(), "acc-1", "EUR")

	return balance, mock, err
}

func record(balanceType, amount, extra string) string {
	return `{"name":"x","balance_type":"` + balanceType + `","balance_amount":{"currency":"EUR","amount":"` +
		amount + `"}` + extra + `}`
}

func TestBalancesPreferClosingBookedThenInterimBookedAndIgnoreTheRest(t *testing.T) {
	t.Parallel()
	const date = `,"reference_date":"2026-08-05"`
	both := `{"balances":[` + record("ITAV", "999.00", date) + `,` + record("ITBD", "20.00", date) + `,` +
		record("CLBD", "10.00", date) + `,` + record("XPCD", "5.00", date) + `]}`
	balance, mock, err := fetchBalance(t, both)
	if err != nil || balance == nil || balance.Amount != "10.00" || balance.CreditDebit != "credit" ||
		balance.Currency != "EUR" || balance.ReferenceDate != "2026-08-05" {
		t.Fatalf("closing booked must win: %+v, %v", balance, err)
	}
	request := mock.requests[len(mock.requests)-1]
	if request.Method != "GET" || request.Path != balancesPath || request.Header.Get("PSU-IP-Address") != "" {
		t.Fatalf("unexpected request: %+v", request)
	}

	interim, _, err := fetchBalance(t, `{"balances":[`+record("OPBD", "1.00", date)+`,`+record("ITBD", "20.00", date)+`]}`)
	if err != nil || interim == nil || interim.Amount != "20.00" {
		t.Fatalf("interim booked is the fallback: %+v, %v", interim, err)
	}
}

func TestBalancesWithoutABookedTypeAreNoBalance(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		`{"balances":[]}`,
		`{"balances":[` + record("ITAV", "5.00", `,"reference_date":"2026-08-05"`) + `,` +
			record("XPCD", "5.00", `,"reference_date":"2026-08-05"`) + `,` +
			record("OPBD", "5.00", `,"reference_date":"2026-08-05"`) + `]}`,
	} {
		balance, _, err := fetchBalance(t, body)
		if err != nil || balance != nil {
			t.Fatalf("no booked balance must be (nil, nil): %+v, %v", balance, err)
		}
	}
}

func TestBalancesSignsFollowTheIndicatorOrTheMinus(t *testing.T) {
	t.Parallel()
	const date = `,"reference_date":"2026-08-05"`
	debit, _, err := fetchBalance(t, `{"balances":[`+record("CLBD", "40.10", date+`,"credit_debit_indicator":"DBIT"`)+`]}`)
	if err != nil || debit == nil || debit.CreditDebit != "debit" || debit.Amount != "40.10" {
		t.Fatalf("DBIT = %+v, %v", debit, err)
	}
	minus, _, err := fetchBalance(t, `{"balances":[`+record("CLBD", "-40.10", date)+`]}`)
	if err != nil || minus == nil || minus.CreditDebit != "debit" || minus.Amount != "40.10" {
		t.Fatalf("a minus = %+v, %v", minus, err)
	}
	fallback, _, err := fetchBalance(t, `{"balances":[`+record("CLBD", "3.00", `,"last_change_date_time":"2026-08-04T10:11:12Z"`)+`]}`)
	if err != nil || fallback == nil || fallback.ReferenceDate != "2026-08-04" {
		t.Fatalf("reference date falls back to the change date: %+v, %v", fallback, err)
	}
}

func TestBalancesDropAnythingThePhoneWouldRefuse(t *testing.T) {
	t.Parallel()
	const date = `,"reference_date":"2026-08-05"`
	cases := map[string]string{
		"exponent amount":        record("CLBD", "1e3", date),
		"comma amount":           record("CLBD", "1,5", date),
		"empty amount":           record("CLBD", "", date),
		"impossible date":        record("CLBD", "1.00", `,"reference_date":"2026-02-31"`),
		"no date at all":         record("CLBD", "1.00", ``),
		"minus with credit":      record("CLBD", "-1.00", date+`,"credit_debit_indicator":"CRDT"`),
		"unknown indicator":      record("CLBD", "1.00", date+`,"credit_debit_indicator":"XXXX"`),
		"currency not account's": `{"balance_type":"CLBD","balance_amount":{"currency":"USD","amount":"1.00"}` + date + `}`,
		"lowercase currency":     `{"balance_type":"CLBD","balance_amount":{"currency":"eur","amount":"1.00"}` + date + `}`,
	}
	for name, balanceRecord := range cases {
		balance, _, err := fetchBalance(t, `{"balances":[`+balanceRecord+`]}`)
		if balance != nil || !errors.Is(err, banking.ErrUnusableBalance) {
			t.Errorf("%s: (%+v, %v), want ErrUnusableBalance", name, balance, err)
		}
	}
}

func TestBalancesSurfaceProviderFailuresAsClasses(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, _, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)
	mock.fail(balancesPath, 429, `{"error":"RATE_LIMITED"}`)
	if _, err := service.client.Balances(context.Background(), "acc-1", "EUR"); !errors.Is(err, banking.ErrRateLimited) {
		t.Fatalf("429 = %v, want ErrRateLimited", err)
	}
	for _, status := range []int{401, 403, 404} {
		mock.fail(balancesPath, status, `{"error":"EXPIRED_SESSION"}`)
		if _, err := service.client.Balances(context.Background(), "acc-1", "EUR"); !errors.Is(err, banking.ErrBalanceUnavailable) ||
			errors.Is(err, banking.ErrConsentExpired) {
			t.Fatalf("%d = %v, want only ErrBalanceUnavailable", status, err)
		}
	}
	mock.respond(balancesPath, `not json`)
	mock.fail(balancesPath, 200, `not json`)
	if _, err := service.client.Balances(context.Background(), "acc-1", "EUR"); !errors.Is(err, banking.ErrMalformedResponse) {
		t.Fatalf("garbage = %v, want ErrMalformedResponse", err)
	}
}
