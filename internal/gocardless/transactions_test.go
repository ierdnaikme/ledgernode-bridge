package gocardless

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

const transactionsBody = `{"transactions":{
 "booked":[{"entryReference":"r1","bookingDate":"2026-10-01","transactionAmount":{"amount":-12.50,"currency":"EUR"},"creditorName":"Shop"},
           {"entryReference":"r2","bookingDate":"2026-10-02","transactionAmount":{"amount":"3.00","currency":"EUR"}}],
 "pending":[{"transactionAmount":{"amount":"1.00","currency":"EUR"}}]}}`

func TestTransactionsSendsWindowAndDecodesRows(t *testing.T) {
	service, seen := institutionService(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(transactionsBody))
	})
	result, err := service.Transactions(context.Background(), "acc/1", "2026-09-01", "2026-10-23")
	if err != nil {
		t.Fatal(err)
	}
	if len(*seen) != 1 || !strings.HasPrefix((*seen)[0], "GET /api/v2/accounts/acc%2F1/transactions/?") ||
		!strings.Contains((*seen)[0], "date_from=2026-09-01") || !strings.Contains((*seen)[0], "date_to=2026-10-23") ||
		!strings.Contains((*seen)[0], "Bearer ") {
		t.Fatalf("unexpected request %v", *seen)
	}
	if len(result.Booked()) != 2 || result.PendingCount() != 1 {
		t.Fatalf("booked %d pending %d", len(result.Booked()), result.PendingCount())
	}
	if got := result.Booked()[0].TransactionAmount.Amount; got != "-12.50" {
		t.Fatalf("amount %q", got)
	}
}

func TestTransactionsRejectsBadDatesWithoutContactingProvider(t *testing.T) {
	service, seen := institutionService(t, func(w http.ResponseWriter, r *http.Request) {})
	for _, bad := range []string{"2026-13-01", "26-10-01", "2026-10-01T00:00:00Z", "2026-2-3"} {
		if _, err := service.Transactions(context.Background(), "acc", bad, ""); !errors.Is(err, banking.ErrMalformedResponse) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	if len(*seen) != 0 {
		t.Fatalf("provider contacted: %v", *seen)
	}
}

func TestTransactionsClassifiesFailuresAndOversize(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   error
	}{
		{http.StatusBadRequest, `{}`, ErrUnsupportedPeriod},
		{http.StatusConflict, `{"status":"PROCESSING"}`, ErrBankUnavailable},
		{http.StatusConflict, `{"status":"SUSPENDED"}`, ErrConsentExpired},
		{http.StatusNotFound, `{}`, ErrConsentExpired},
		{http.StatusOK, `{"transactions":`, banking.ErrMalformedResponse},
	}
	for _, tc := range cases {
		service, _ := institutionService(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		})
		if _, err := service.Transactions(context.Background(), "acc", "", ""); !errors.Is(err, tc.want) {
			t.Fatalf("status %d: %v want %v", tc.status, err, tc.want)
		}
	}
	rows := strings.Repeat(`{"entryReference":"x"},`, maxTransactions) + `{"entryReference":"y"}`
	service, _ := institutionService(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"transactions":{"booked":[` + rows + `]}}`))
	})
	if _, err := service.Transactions(context.Background(), "acc", "", ""); !errors.Is(err, banking.ErrMalformedResponse) {
		t.Fatalf("oversize: %v", err)
	}
}
