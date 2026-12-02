package gocardless

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

func TestDeleteRequisitionConfirmsOn200And404(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusNotFound} {
		service, seen := institutionService(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"summary":"Not found","detail":"secret detail"}`))
		})
		if err := service.client.DeleteRequisition(context.Background(), "req-1"); err != nil {
			t.Fatalf("status %d: err = %v", status, err)
		}
		if got := (*seen)[0]; got != "DELETE /api/v2/requisitions/req-1/ Bearer tok-abc" {
			t.Fatalf("request = %q", got)
		}
	}
}

func TestDeleteRequisitionTreatsEverythingElseAsUnconfirmed(t *testing.T) {
	cases := map[int]error{
		http.StatusAccepted:            ErrMalformedResponse,
		http.StatusNoContent:           ErrMalformedResponse,
		http.StatusBadRequest:          ErrMalformedResponse,
		http.StatusUnauthorized:        ErrMalformedResponse,
		http.StatusPaymentRequired:     ErrUsageLimit,
		http.StatusTooManyRequests:     ErrRateLimited,
		http.StatusInternalServerError: ErrBankUnavailable,
	}
	for status, want := range cases {
		service, _ := institutionService(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
		err := service.client.DeleteRequisition(context.Background(), "req-1")
		if err == nil || !errors.Is(err, want) {
			t.Fatalf("status %d: err = %v, want %v", status, err, want)
		}
	}
}

func TestDeleteRequisitionNetworkFailureIsAnError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/token/new/" {
			_, _ = w.Write([]byte(goodToken))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	service := NewService(nil, Config{APIBaseURL: server.URL})
	service.tokens = NewTokenManager(service.minter, fixedSecrets, nil)
	service.client = NewClient(service.tokens, ClientConfig{BaseURL: server.URL})
	server.Close()
	if err := service.Revoke(context.Background(), "req-1"); err == nil {
		t.Fatal("closed server reported confirmed revocation")
	}
}

func TestDeleteRequisitionEscapesTheIdentifierAndRefusesUnsafeOnes(t *testing.T) {
	service, seen := institutionService(t, func(w http.ResponseWriter, _ *http.Request) {})
	if err := service.client.DeleteRequisition(context.Background(), ""); err == nil {
		t.Fatal("empty identifier accepted")
	}
	if len(*seen) != 0 {
		t.Fatalf("provider contacted: %v", *seen)
	}
	if err := service.client.DeleteRequisition(context.Background(), "a/../b?x"); err != nil {
		t.Fatal(err)
	}
	if got := (*seen)[0]; !strings.HasPrefix(got, "DELETE /api/v2/requisitions/a%2F..%2Fb%3Fx/ ") {
		t.Fatalf("request = %q", got)
	}
}

func TestServiceRegistersItsRevokerWithTheSharedLifecycle(t *testing.T) {
	lifecycle := banking.NewLifecycle(nil, nil)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/token/new/" {
			_, _ = w.Write([]byte(goodToken))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	service := NewService(nil, Config{APIBaseURL: server.URL, Lifecycle: lifecycle})
	if service.lifecycle != lifecycle {
		t.Fatal("service did not keep the shared lifecycle")
	}
	var _ banking.Revoker = service
}
