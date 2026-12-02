package gocardless

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const institutionList = `[
 {"id":"B_LU","name":"Bank B","bic":"BBBBLULL","transaction_total_days":"730","max_access_valid_for_days":"90","countries":["LU"],"logo":"https://example.invalid/b.png"},
 {"id":"A_LU","name":"Bank A","bic":"","transaction_total_days":90,"countries":["LU","FR"]}
]`

func institutionService(t *testing.T, handler http.HandlerFunc) (*Service, *[]string) {
	t.Helper()
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/token/new/" {
			_, _ = w.Write([]byte(goodToken))
			return
		}
		seen = append(seen, r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("Authorization"))
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	service := NewService(nil, Config{APIBaseURL: server.URL})
	service.tokens = NewTokenManager(service.minter, fixedSecrets, nil)
	service.client = NewClient(service.tokens, ClientConfig{BaseURL: server.URL})

	return service, &seen
}

func TestBanksListsInAPIOrder(t *testing.T) {
	service, seen := institutionService(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(institutionList))
	})
	banks, err := service.Banks(context.Background(), "LU")
	if err != nil {
		t.Fatal(err)
	}
	if len(banks) != 2 || banks[0].ID != "B_LU" || banks[1].ID != "A_LU" {
		t.Fatalf("banks = %+v", banks)
	}
	if got := (*seen)[0]; got != "GET /api/v2/institutions/?country=LU Bearer tok-abc" {
		t.Fatalf("request = %q", got)
	}
}

func TestBanksRejectsBadCountryWithoutContactingProvider(t *testing.T) {
	service, seen := institutionService(t, func(http.ResponseWriter, *http.Request) {})
	for _, country := range []string{"", "lu", "LUX", "L1", "LU&x=1"} {
		if _, err := service.Banks(context.Background(), country); !errors.Is(err, ErrUnknownBank) {
			t.Fatalf("country %q: err = %v", country, err)
		}
	}
	if len(*seen) != 0 {
		t.Fatalf("provider contacted: %v", *seen)
	}
}

func TestBanksRejectsMalformedAndOversizeCatalogs(t *testing.T) {
	cases := map[string]string{
		"not an array": `{"id":"X"}`,
		"malformed":    `[`,
	}
	for name, body := range cases {
		service, _ := institutionService(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) })
		if _, err := service.Banks(context.Background(), "LU"); !errors.Is(err, ErrMalformedResponse) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	var big strings.Builder
	big.WriteString("[")
	for i := 0; i <= maxInstitutions; i++ {
		if i > 0 {
			big.WriteString(",")
		}
		big.WriteString(`{"id":"X","name":"A","countries":["LU"]}`)
	}
	big.WriteString("]")
	service, _ := institutionService(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(big.String())) })
	if _, err := service.Banks(context.Background(), "LU"); !errors.Is(err, ErrMalformedResponse) {
		t.Fatalf("oversize: err = %v", err)
	}
}

func TestBanksSkipsInvalidEntriesAndKeepsTheRestInOrder(t *testing.T) {
	bad := map[string]string{
		"empty id":      `{"id":"","name":"X","countries":["LU"]}`,
		"control name":  `{"id":"X","name":"A\u0007","countries":["LU"]}`,
		"long name":     `{"id":"X","name":"` + strings.Repeat("n", maxIdentifierLength+1) + `","countries":["LU"]}`,
		"bad country":   `{"id":"X","name":"A","countries":["lux"]}`,
		"negative days": `{"id":"X","name":"A","transaction_total_days":"-1","countries":["LU"]}`,
		"too many days": `{"id":"X","name":"A","transaction_total_days":"999999","countries":["LU"]}`,
		"not an object": `7`,
		"null":          `null`,
	}
	const good1 = `{"id":"G1","name":"Good one","countries":["LU"]}`
	const good2 = `{"id":"G2","name":"Good two","countries":["LU"],"transaction_total_days":"90"}`
	for name, entry := range bad {
		service, _ := institutionService(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("[" + good1 + "," + entry + "," + good2 + "]"))
		})
		banks, err := service.Banks(context.Background(), "LU")
		if err != nil {
			t.Fatalf("%s: err = %v", name, err)
		}
		if len(banks) != 2 || banks[0].ID != "G1" || banks[1].ID != "G2" {
			t.Fatalf("%s: banks = %+v", name, banks)
		}

		// Reading that one institution on its own stays strict.
		strict, _ := institutionService(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(entry)) })
		if _, err := strict.institution(context.Background(), "X"); err == nil {
			t.Fatalf("%s: a single read accepted the entry", name)
		}
	}

	service, _ := institutionService(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("[" + bad["empty id"] + "," + bad["bad country"] + "]"))
	})
	banks, err := service.Banks(context.Background(), "LU")
	if err != nil || len(banks) != 0 {
		t.Fatalf("all-bad catalog: %+v, %v", banks, err)
	}
}

func TestBanksClassifiesProviderFailures(t *testing.T) {
	service, _ := institutionService(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"summary":"secret detail"}`))
	})
	_, err := service.Banks(context.Background(), "LU")
	if !errors.Is(err, ErrRateLimited) || strings.Contains(err.Error(), "secret detail") {
		t.Fatalf("err = %v", err)
	}
}

func TestInstitutionReadsOneAndEscapesTheID(t *testing.T) {
	service, seen := institutionService(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"A B/..","name":"Bank","countries":["LU"],"transaction_total_days":"90"}`))
	})
	institution, err := service.institution(context.Background(), "A B/..")
	if err != nil {
		t.Fatal(err)
	}
	if days, ok := institution.TransactionTotalDays.Value(); institution.Name != "Bank" || !ok || days != 90 {
		t.Fatalf("institution = %+v", institution)
	}
	if got := (*seen)[0]; got != "GET /api/v2/institutions/A%20B%2F../ Bearer tok-abc" {
		t.Fatalf("request = %q", got)
	}
}

func TestInstitutionRejectsMismatchedAndInvalid(t *testing.T) {
	service, _ := institutionService(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"OTHER","name":"Bank","countries":["LU"]}`))
	})
	if _, err := service.institution(context.Background(), "WANTED"); !errors.Is(err, ErrMalformedResponse) {
		t.Fatalf("mismatch: err = %v", err)
	}
	if _, err := service.institution(context.Background(), ""); !errors.Is(err, ErrUnknownBank) {
		t.Fatalf("empty: err = %v", err)
	}
	if _, err := service.institution(context.Background(), "A\x00"); !errors.Is(err, ErrUnknownBank) {
		t.Fatalf("control: err = %v", err)
	}
	missing, _ := institutionService(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	if _, err := missing.institution(context.Background(), "GONE"); !errors.Is(err, ErrUnknownBank) {
		t.Fatalf("404: err = %v", err)
	}
}

func TestBanksRefuseTheSandboxCountryByDefault(t *testing.T) {
	service, seen := institutionService(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(authSandboxInstitution))
	})
	if _, err := service.Banks(context.Background(), SandboxCountry); !errors.Is(err, ErrUnknownBank) {
		t.Fatalf("err = %v", err)
	}
	if len(*seen) != 0 {
		t.Fatalf("provider contacted: %v", *seen)
	}
}

func TestBanksListsOnlyTheSandboxBankForTheSandboxCountry(t *testing.T) {
	service, seen := institutionService(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/institutions/"+SandboxInstitutionID+"/" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(authSandboxInstitution))
	})
	service.allowSandbox = true
	banks, err := service.Banks(context.Background(), SandboxCountry)
	if err != nil {
		t.Fatal(err)
	}
	if len(banks) != 1 || banks[0].ID != SandboxInstitutionID || banks[0].Name != "Sandbox Finance" {
		t.Fatalf("banks = %+v", banks)
	}
	if len(*seen) != 1 || (*seen)[0] != "GET /api/v2/institutions/SANDBOXFINANCE_SFIN0000/ Bearer tok-abc" {
		t.Fatalf("requests = %v", *seen)
	}
}

func TestBanksReportsACatalogBadRequestAsAnUnknownCountry(t *testing.T) {
	service, _ := institutionService(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"summary":"secret detail"}`))
	})
	_, err := service.Banks(context.Background(), "ZZ")
	if !errors.Is(err, ErrUnknownBank) || strings.Contains(err.Error(), "secret detail") {
		t.Fatalf("err = %v", err)
	}
}
