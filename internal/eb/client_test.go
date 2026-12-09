package eb

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRequestsAreSignedAndCarryNoPSUHeaders(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, _, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)

	if _, err := service.VerifyCredentials(context.Background()); err != nil {
		t.Fatal(err)
	}
	recorded := mock.lastRequest(t)
	if recorded.Method != http.MethodGet || recorded.Path != "/application" {
		t.Fatalf("request = %s %s", recorded.Method, recorded.Path)
	}
	token := strings.TrimPrefix(recorded.Header.Get("Authorization"), "Bearer ")
	if token == recorded.Header.Get("Authorization") {
		t.Fatal("authorization header is not a bearer token")
	}
	segments := strings.Split(token, ".")
	if len(segments) != 3 {
		t.Fatalf("token segments = %d", len(segments))
	}
	signature, err := base64.RawURLEncoding.DecodeString(segments[2])
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(segments[0] + "." + segments[1]))
	if err := rsa.VerifyPKCS1v15(&testKey(t).PublicKey, crypto.SHA256, digest[:], signature); err != nil {
		t.Fatalf("request token does not verify: %v", err)
	}
	if recorded.Header.Get("Accept") != "application/json" {
		t.Fatalf("accept header = %q", recorded.Header.Get("Accept"))
	}
	// PSD2 unattended access: no PSU identity may travel with background traffic, and the
	// connector's tailnet address must never appear as a PSU IP.
	for name := range recorded.Header {
		if strings.HasPrefix(strings.ToLower(name), "psu-") {
			t.Fatalf("PSU header %q was sent", name)
		}
	}
}

func TestBanksFilterAndRejectMalformedEntries(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, _, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)
	mock.respond("/aspsps", `{"aspsps":[{"name":"Test Bank","country":"FI","maximum_consent_validity":7776000}]}`)

	banks, err := service.Banks(context.Background(), "FI")
	if err != nil {
		t.Fatal(err)
	}
	if len(banks) != 1 || banks[0].Name != "Test Bank" || *banks[0].MaximumConsentValidity != 7776000 {
		t.Fatalf("banks = %+v", banks)
	}
	if got := mock.lastRequest(t).Query.Get("country"); got != "FI" {
		t.Fatalf("country query = %q", got)
	}

	mock.respond("/aspsps", `{"aspsps":[{"name":"Bad Bank","country":"FINLAND"}]}`)
	if _, err := service.Banks(context.Background(), "FI"); !errors.Is(err, ErrMalformedResponse) {
		t.Fatalf("malformed catalog error = %v", err)
	}
	if _, err := service.Banks(context.Background(), "finland"); !errors.Is(err, ErrUnknownBank) {
		t.Fatalf("invalid country error = %v", err)
	}
}

// Real banks embed line breaks in remittance text: OP's Finnish service-fee rows arrive as
// "TILIASIOINNIN PALVELUMAKSUT\nAJALTA 1.7-31.7.2026". Rejecting the page over one such row meant
// an account could never import anything, so rows are now carried through to normalization.
func TestTransactionsCarryProviderTextThrough(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, _, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)
	mock.respond("/accounts/acc-1/transactions", `{"transactions":[
		{"entry_reference":"REF-1","transaction_amount":{"amount":"2.95","currency":"EUR"},
		 "credit_debit_indicator":"DBIT","status":"BOOK","booking_date":"2026-08-07",
		 "remittance_information":["00000000026789907220","TILIASIOINNIN PALVELUMAKSUT        \nAJALTA 1.7-31.7.2026"],
		 "creditor":{"name":"OSUUSPANKKI"}},
		{"entry_reference":"REF-2","transaction_amount":{"amount":"1.00","currency":"EUR"},
		 "credit_debit_indicator":"CRDT","status":"BOOK","booking_date":"2026-08-06"}
	]}`)

	transactions, err := service.client.Transactions(context.Background(), "acc-1", "", "")
	if err != nil {
		t.Fatalf("a newline in remittance text must not fail the page: %v", err)
	}
	if len(transactions) != 2 {
		t.Fatalf("transactions = %d, want 2", len(transactions))
	}
	if !strings.Contains(transactions[0].RemittanceInformation[1], "\n") {
		t.Fatal("the provider's line break must reach normalization intact")
	}
}

// OP returns a signed base64 cursor of ~370 characters. Capping continuation keys at the
// identifier length stopped paging at the first page boundary and failed the whole fetch.
func TestLongProviderContinuationKeyIsFollowed(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, _, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)
	cursor := strings.Repeat("eyJwYXJhbXMiOnsiYWNjb3VudElkIjoi", 12) + ".cc9f0e9cdfc14310"
	if len(cursor) <= maxIdentifierLength {
		t.Fatalf("test cursor is only %d chars; it must exceed the identifier cap", len(cursor))
	}
	mock.handle("/accounts/acc-1/transactions", func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Query().Get("continuation_key") == cursor {
			_, _ = writer.Write([]byte(`{"transactions":[{"entry_reference":"PAGE2",` +
				`"transaction_amount":{"amount":"2.00","currency":"EUR"},` +
				`"credit_debit_indicator":"CRDT","status":"BOOK","booking_date":"2026-08-05"}]}`))
			return
		}
		_, _ = writer.Write([]byte(`{"transactions":[{"entry_reference":"PAGE1",` +
			`"transaction_amount":{"amount":"1.00","currency":"EUR"},` +
			`"credit_debit_indicator":"DBIT","status":"BOOK","booking_date":"2026-08-06"}],` +
			`"continuation_key":"` + cursor + `"}`))
	})

	transactions, err := service.client.Transactions(context.Background(), "acc-1", "", "")
	if err != nil {
		t.Fatalf("a long provider cursor must be followed: %v", err)
	}
	if len(transactions) != 2 || transactions[1].EntryReference != "PAGE2" {
		t.Fatalf("transactions = %+v", transactions)
	}
}

// One unrepresentable row must not cost the caller the rest of the page.
func TestOneUnusableRowDoesNotDropThePage(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, _, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)
	mock.respond("/accounts/acc-1/transactions", `{"transactions":[
		{"entry_reference":"GOOD","transaction_amount":{"amount":"1.00","currency":"EUR"},
		 "credit_debit_indicator":"DBIT","status":"BOOK","booking_date":"2026-08-06"},
		{"entry_reference":"BAD","transaction_amount":{"amount":"nonsense","currency":"euro"},
		 "credit_debit_indicator":"OTHR","status":"BOOK"}
	]}`)

	transactions, err := service.client.Transactions(context.Background(), "acc-1", "", "")
	if err != nil {
		t.Fatalf("one bad row must not fail the page: %v", err)
	}
	if len(transactions) != 2 {
		t.Fatalf("transactions = %d, want both rows handed to normalization", len(transactions))
	}
}

func TestTransactionsFollowPaginationUnderCaps(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, _, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)
	pages := map[string]string{
		"": `{"transactions":[{"entry_reference":"a","transaction_amount":{"amount":"1.00","currency":"EUR"},` +
			`"credit_debit_indicator":"DBIT","status":"BOOK","booking_date":"2026-08-01"}],"continuation_key":"page-2"}`,
		"page-2": `{"transactions":[{"entry_reference":"b","transaction_amount":{"amount":"2.00","currency":"EUR"},` +
			`"credit_debit_indicator":"CRDT","status":"BOOK","booking_date":"2026-08-02"}]}`,
	}
	mock.handle("/accounts/uid%2F1/transactions", func(writer http.ResponseWriter, request *http.Request) {
		body, known := pages[request.URL.Query().Get("continuation_key")]
		if !known {
			writer.WriteHeader(http.StatusBadRequest)
			_, _ = writer.Write([]byte(`{"error":"WRONG_TRANSACTIONS_PERIOD"}`))
			return
		}
		_, _ = writer.Write([]byte(body))
	})

	transactions, err := service.client.Transactions(context.Background(), "uid/1", "2026-08-01", "2026-08-06")
	if err != nil {
		t.Fatal(err)
	}
	if len(transactions) != 2 || transactions[0].EntryReference != "a" || transactions[1].EntryReference != "b" {
		t.Fatalf("transactions = %+v", transactions)
	}
	first := mock.requests[len(mock.requests)-2]
	if first.Query.Get("date_from") != "2026-08-01" || first.Query.Get("date_to") != "2026-08-06" {
		t.Fatalf("date window = %v", first.Query)
	}

	// A provider that keeps handing back the same continuation key must not loop forever.
	mock.handle("/accounts/loop/transactions", func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`{"transactions":[],"continuation_key":"same"}`))
	})
	if _, err := service.client.Transactions(context.Background(), "loop", "", ""); !errors.Is(err, ErrMalformedResponse) {
		t.Fatalf("continuation loop error = %v", err)
	}
}

func TestSessionDetailsValidateAccountShapes(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, _, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)
	mock.respond("/sessions/session%2F1", `{"status":"AUTHORIZED","accounts":["uid-1"],`+
		`"accounts_data":[{"uid":"uid-1","currency":"EUR","identification_hash":"hash-1"}]}`)

	details, err := service.client.SessionDetails(context.Background(), "session/1")
	if err != nil {
		t.Fatal(err)
	}
	if details.Status != "AUTHORIZED" || len(details.Data) != 1 || details.Data[0].UID != "uid-1" {
		t.Fatalf("details = %+v", details)
	}

	mock.respond("/sessions/session%2F1", `{"status":"AUTHORIZED","accounts_data":[{"uid":"uid-1","currency":"euro"}]}`)
	if _, err := service.client.SessionDetails(context.Background(), "session/1"); !errors.Is(err, ErrMalformedResponse) {
		t.Fatalf("malformed session details error = %v", err)
	}
}

func TestTransactionPageCapRejectsRunawayProvider(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, _, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)
	page := 0
	mock.handle("/accounts/runaway/transactions", func(writer http.ResponseWriter, _ *http.Request) {
		page++
		_, _ = fmt.Fprintf(writer, `{"transactions":[],"continuation_key":"key-%d"}`, page)
	})
	if _, err := service.client.Transactions(context.Background(), "runaway", "", ""); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("page cap error = %v", err)
	}
	if page != maxTransactionPages {
		t.Fatalf("followed %d pages, want %d", page, maxTransactionPages)
	}
}

func TestOversizedResponseIsRejectedNotTruncated(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, _, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)
	service.client.maxResponseBytes = 1024
	mock.handle("/aspsps", func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`{"aspsps":[` + strings.Repeat(`{"name":"Padding Bank","country":"FI"},`, 100) + `{"name":"Last","country":"FI"}]}`))
	})
	if _, err := service.Banks(context.Background(), "FI"); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("oversized response error = %v", err)
	}
}

func TestRedirectsCannotLeaveTheConfiguredOrigin(t *testing.T) {
	t.Parallel()
	// Count only the redirect's own target. Under a loaded parallel run, a late request from another
	// test can reach this server when it reuses a just-closed listener's port.
	var redirected atomic.Int32
	internal := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/private" {
			redirected.Add(1)
		}
		_, _ = writer.Write([]byte(`{"aspsps":[]}`))
	}))
	defer internal.Close()

	mock := newMockEnableBanking(t)
	service, _, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)
	for _, status := range []int{
		http.StatusFound,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect,
	} {
		mock.handle("/aspsps", func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("Location", internal.URL+"/private")
			writer.WriteHeader(status)
		})
		if _, err := service.Banks(context.Background(), "FI"); !errors.Is(err, ErrMalformedResponse) {
			t.Fatalf("status %d redirect error = %v", status, err)
		}
	}
	if count := redirected.Load(); count != 0 {
		t.Fatalf("cross-origin redirect reached its target %d times", count)
	}
}

func TestRedirectPolicyRejectsDowngradeAndSubdomainsBeforeCallerPolicy(t *testing.T) {
	t.Parallel()
	callerError := errors.New("caller policy reached")
	callerCalls := 0
	client := NewClient(nil, ClientConfig{
		BaseURL: "https://api.example",
		HTTPClient: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			callerCalls++
			return callerError
		}},
	})
	for _, target := range []string{
		"http://api.example/next",
		"https://sub.api.example/next",
		"https://api.example.evil/next",
	} {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := client.httpClient.CheckRedirect(request, nil); !errors.Is(err, errRedirectOrigin) {
			t.Fatalf("redirect %q error = %v", target, err)
		}
	}
	if callerCalls != 0 {
		t.Fatalf("caller policy saw %d unsafe redirect(s)", callerCalls)
	}
	sameOrigin, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.example/next", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.httpClient.CheckRedirect(sameOrigin, nil); !errors.Is(err, callerError) {
		t.Fatalf("same-origin redirect did not preserve caller policy: %v", err)
	}
}

func TestRedirectPolicyCannotMutateARequestOffOrigin(t *testing.T) {
	t.Parallel()
	client := NewClient(nil, ClientConfig{
		BaseURL: "https://api.example",
		HTTPClient: &http.Client{CheckRedirect: func(request *http.Request, _ []*http.Request) error {
			request.URL.Scheme = "http"
			request.URL.Host = "internal.example"

			return nil
		}},
	})
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.example/next", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.httpClient.CheckRedirect(request, nil); !errors.Is(err, errRedirectOrigin) {
		t.Fatalf("mutated redirect error = %v", err)
	}
}

func TestProviderFailuresMapToClasses(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		status int
		body   string
		want   error
		class  string
	}{
		{"unauthorized", http.StatusUnauthorized, `{}`, ErrInvalidCredential, "credentials"},
		{"wrong credentials", http.StatusBadRequest, `{"error":"WRONG_CREDENTIALS_PROVIDED"}`, ErrInvalidCredential, "credentials"},
		{"forbidden", http.StatusForbidden, `{}`, ErrConsentExpired, "consent_expired"},
		{"revoked session", http.StatusBadRequest, `{"error":"REVOKED_SESSION"}`, ErrConsentExpired, "consent_expired"},
		{"rate limited", http.StatusTooManyRequests, `{}`, ErrRateLimited, "rate_limited"},
		{"aspsp rate limit", http.StatusBadRequest, `{"error":"ASPSP_RATE_LIMIT_EXCEEDED"}`, ErrRateLimited, "rate_limited"},
		{"server error", http.StatusBadGateway, `{}`, ErrBankUnavailable, "bank_unavailable"},
		{"aspsp timeout", http.StatusBadRequest, `{"error":"ASPSP_TIMEOUT"}`, ErrBankUnavailable, "bank_unavailable"},
		{"unusable", http.StatusTeapot, `{"error":"SOMETHING_NEW","message":"secret detail"}`, ErrMalformedResponse, "malformed_response"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			mock := newMockEnableBanking(t)
			service, _, _ := newTestService(t, mock)
			installTestCredentials(t, service, mock)
			mock.fail("/aspsps", testCase.status, testCase.body)
			_, err := service.Banks(context.Background(), "FI")
			if !errors.Is(err, testCase.want) {
				t.Fatalf("error = %v, want %v", err, testCase.want)
			}
			if FailureClass(err) != testCase.class {
				t.Fatalf("class = %q, want %q", FailureClass(err), testCase.class)
			}
			if strings.Contains(err.Error(), "secret detail") {
				t.Fatal("provider message leaked into the error")
			}
		})
	}
}

func TestUnconfiguredCredentialsBlockEveryCall(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, _, _ := newTestService(t, mock)
	if _, err := service.Banks(context.Background(), "FI"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("banks error = %v", err)
	}
	if _, err := service.VerifyCredentials(context.Background()); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("verify error = %v", err)
	}
	if len(mock.requests) != 0 {
		t.Fatal("unconfigured connector contacted the provider")
	}
}

// Nordea First Card is business-only. Asking for personal access made Enable Banking reject the
// authorization with WRONG_ASPSP_PROVIDED, which used to surface as an opaque malformed_response.
func TestAccessTypeFollowsTheCatalog(t *testing.T) {
	t.Parallel()
	for name, testCase := range map[string]struct {
		types []string
		want  string
		error bool
	}{
		"personal and business": {[]string{"business", "personal"}, "personal", false},
		"personal only":         {[]string{"personal"}, "personal", false},
		"business only":         {[]string{"business"}, "business", false},
		"unpublished":           {nil, "personal", false},
		"unknown types only":    {[]string{"corporate"}, "", true},
	} {
		bank := Bank{Name: "Test Bank", Country: "FI", PSUTypes: testCase.types}
		access, err := bank.AccessType()
		if testCase.error {
			if !errors.Is(err, ErrBankRejectedAccess) {
				t.Fatalf("%s error = %v", name, err)
			}
			continue
		}
		if err != nil || access != testCase.want {
			t.Fatalf("%s = %q, %v, want %q", name, access, err, testCase.want)
		}
		if bank.BusinessOnly() != (testCase.want == "business") {
			t.Fatalf("%s BusinessOnly = %v", name, bank.BusinessOnly())
		}
	}
}

func TestAuthorizationRequestsTheCatalogAccessType(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, _, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)
	mock.respond("/aspsps", `{"aspsps":[{"name":"Corporate Bank","country":"FI",`+
		`"psu_types":["business"],"maximum_consent_validity":7776000}]}`)
	mock.respond("/auth", `{"url":"https://bank.example/sca"}`)

	if _, err := service.StartAuthorization(context.Background(), "Corporate Bank", "FI", ""); err != nil {
		t.Fatal(err)
	}
	var body struct {
		PSUType string `json:"psu_type"`
	}
	for _, recorded := range mock.requests {
		if recorded.Path == "/auth" {
			if err := json.Unmarshal([]byte(recorded.Body), &body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if body.PSUType != "business" {
		t.Fatalf("psu_type = %q, want business", body.PSUType)
	}
}

func TestRejectedAccessTypeGetsItsOwnClass(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, _, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)
	mock.respond("/aspsps", `{"aspsps":[{"name":"Test Bank","country":"FI"}]}`)
	mock.fail("/auth", http.StatusUnprocessableEntity, `{"error":"WRONG_ASPSP_PROVIDED"}`)

	_, err := service.StartAuthorization(context.Background(), "Test Bank", "FI", "")
	if !errors.Is(err, ErrBankRejectedAccess) {
		t.Fatalf("error = %v, want ErrBankRejectedAccess", err)
	}
	if FailureClass(err) != "bank_not_supported" {
		t.Fatalf("class = %q", FailureClass(err))
	}
}

// Every request must stay on the configured Enable Banking origin, so a provider identifier or
// pagination cursor can never retarget one at another host.
func TestClientPinsItsOrigin(t *testing.T) {
	t.Parallel()
	for _, unusable := range []string{"", "not a url", "ftp://api.example", "/relative"} {
		if _, err := originOf(unusable); err == nil {
			t.Fatalf("originOf(%q) was accepted", unusable)
		}
	}
	origin, err := originOf("https://api.enablebanking.com/")
	if err != nil || origin != "https://api.enablebanking.com" {
		t.Fatalf("origin = %q, %v", origin, err)
	}
	// An unusable override falls back to the published API rather than sending requests somewhere
	// unintended.
	client := NewClient(nil, ClientConfig{BaseURL: "not a url"})
	if client.baseURL != DefaultBaseURL || client.origin != "https://api.enablebanking.com" {
		t.Fatalf("fallback = %q / %q", client.baseURL, client.origin)
	}
}

// Every page stays referenced until the last one arrives, so the pages together are bounded, not
// only each page and their count (review F-22).
func TestTransactionPagesAreBoundedInTotalBytes(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, _, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)
	padding := strings.Repeat("x", 4<<20)
	page := 0
	lastPage := 0
	mock.handle("/accounts/long/transactions", func(writer http.ResponseWriter, _ *http.Request) {
		page++
		continuation := fmt.Sprintf(`"key-%d"`, page)
		if lastPage != 0 && page >= lastPage {
			continuation = `""`
		}
		_, _ = fmt.Fprintf(writer,
			`{"transactions":[{"entry_reference":"R-%d","remittance_information":[%q]}],"continuation_key":%s}`,
			page, padding, continuation)
	})

	// Positive control: three such pages are well under the bound.
	lastPage = 3
	rows, err := service.client.Transactions(context.Background(), "long", "", "")
	if err != nil || len(rows) != 3 {
		t.Fatalf("three long pages = %d rows, %v", len(rows), err)
	}

	page, lastPage = 0, 0
	if _, err := service.client.Transactions(context.Background(), "long", "", ""); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("total byte bound error = %v", err)
	}
	if want := maxTransactionBytes/len(padding) + 1; page > want || page >= maxTransactionPages {
		t.Fatalf("followed %d pages of 4 MiB, want at most %d", page, want)
	}
}

// A session or account Enable Banking no longer knows, as after the application's key or the
// application itself is replaced, needs a new authorization. These answers come with statuses that
// carry no meaning of their own, and used to read as an unreachable bank.
func TestUnknownSessionNeedsReconnection(t *testing.T) {
	t.Parallel()
	for _, testCase := range []struct {
		status int
		code   string
		want   error
		class  string
	}{
		{http.StatusNotFound, "SESSION_DOES_NOT_EXIST", ErrConsentExpired, "consent_expired"},
		{http.StatusNotFound, "ACCOUNT_DOES_NOT_EXIST", ErrConsentExpired, "consent_expired"},
		{http.StatusUnprocessableEntity, "WRONG_SESSION_STATUS", ErrConsentExpired, "consent_expired"},
		{http.StatusBadRequest, "UNAUTHORIZED_ACCESS", ErrInvalidCredential, "credentials"},
		// Control: an undocumented code on the same status still reads as an unusable response.
		{http.StatusNotFound, "SOMETHING_ELSE", ErrMalformedResponse, "malformed_response"},
	} {
		for _, path := range []string{"/sessions/S-1", "/accounts/A-1/transactions"} {
			mock := newMockEnableBanking(t)
			service, _, _ := newTestService(t, mock)
			installTestCredentials(t, service, mock)
			mock.fail(path, testCase.status, fmt.Sprintf(`{"code":%d,"message":"x","error":%q}`, testCase.status, testCase.code))

			var err error
			if strings.HasPrefix(path, "/sessions/") {
				_, err = service.client.SessionDetails(context.Background(), "S-1")
			} else {
				_, err = service.client.Transactions(context.Background(), "A-1", "", "")
			}
			if !errors.Is(err, testCase.want) || FailureClass(err) != testCase.class {
				t.Fatalf("%s %d %s = %v (%s), want %s", path, testCase.status, testCase.code, err,
					FailureClass(err), testCase.class)
			}
		}
	}
}
