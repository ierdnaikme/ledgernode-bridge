package gocardless

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

type fixedToken string

func (f fixedToken) Token(context.Context) (string, error) { return string(f), nil }

type failingToken struct{ err error }

func (f failingToken) Token(context.Context) (string, error) { return "", f.err }

// respondWith serves one fixed status and body and records the last request.
func respondWith(t *testing.T, status int, body string) (*httptest.Server, *http.Request) {
	t.Helper()
	last := new(http.Request)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		*last = *request.Clone(context.Background())
		writer.WriteHeader(status)
		_, _ = writer.Write([]byte(body))
	}))
	t.Cleanup(server.Close)

	return server, last
}

func TestClassifyEveryTableRow(t *testing.T) {
	const (
		invalidToken = `{"summary":"Invalid token","detail":"Token is invalid or expired","status_code":401}` //nolint:gosec // G101: a provider error body, not a credential.
		ipDenied     = `{"summary":"IP address access denied","status_code":403}`
		processing   = `{"summary":"Account is processing","status":"PROCESSING","status_code":409}`
		discovered   = `{"status":"DISCOVERED"}`
		suspended    = `{"status":"SUSPENDED"}`
	)
	cases := []struct {
		name   string
		kind   endpointKind
		status int
		body   string
		want   error
	}{
		{"429 token", endpointToken, 429, `{}`, ErrRateLimited},
		{"429 transactions", endpointAccountTransactions, 429, ``, ErrRateLimited},
		{"429 beats invalid token summary", endpointAccountDetails, 429, invalidToken, ErrRateLimited},
		{"token 401", endpointToken, 401, ``, ErrInvalidCredential},
		{"token 403", endpointToken, 403, `not json`, ErrInvalidCredential},
		{"402 requisition create", endpointRequisitionCreate, 402, `{}`, ErrUsageLimit},
		{"402 agreement create", endpointAgreementCreate, 402, ``, ErrUsageLimit},
		{"402 transactions", endpointAccountTransactions, 402, ``, ErrUsageLimit},
		{"invalid token summary", endpointInstitutions, 401, invalidToken, ErrInvalidCredential},
		{"invalid token summary padded", endpointRequisitionRead, 401, `{"summary":"  Invalid token "}`, ErrInvalidCredential},
		{"invalid token beats consent row", endpointAccountTransactions, 401, invalidToken, ErrInvalidCredential},
		{"ip denied", endpointInstitutions, 403, ipDenied, ErrInvalidCredential},
		{"ip denied beats consent row", endpointAccountDetails, 403, ipDenied, ErrInvalidCredential},
		{"ip denied summary on 401 is not a match", endpointInstitutions, 401, ipDenied, ErrMalformedResponse},
		{"summary compared exactly", endpointInstitutions, 401, `{"summary":"invalid token"}`, ErrMalformedResponse},
		{"requisition 401", endpointRequisitionRead, 401, `{}`, ErrConsentExpired},
		{"requisition 403", endpointRequisitionRead, 403, `{"summary":"Other"}`, ErrConsentExpired},
		{"requisition 404", endpointRequisitionRead, 404, ``, ErrConsentExpired},
		{"metadata 404", endpointAccountMetadata, 404, ``, ErrConsentExpired},
		{"details 401", endpointAccountDetails, 401, ``, ErrConsentExpired},
		{"transactions 403", endpointAccountTransactions, 403, ``, ErrConsentExpired},
		{"transactions 404", endpointAccountTransactions, 404, ``, ErrConsentExpired},
		{"institutions 404 is malformed", endpointInstitutions, 404, ``, ErrMalformedResponse},
		{"single institution 404 is unknown bank", endpointInstitution, 404, ``, ErrUnknownBank},
		{"institutions 401 other summary is malformed", endpointInstitutions, 401, `{}`, ErrMalformedResponse},
		{"requisition create 404 is malformed", endpointRequisitionCreate, 404, ``, ErrMalformedResponse},
		{"details 409 processing", endpointAccountDetails, 409, processing, ErrBankUnavailable},
		{"transactions 409 discovered", endpointAccountTransactions, 409, discovered, ErrBankUnavailable},
		{"transactions 409 suspended", endpointAccountTransactions, 409, suspended, ErrConsentExpired},
		{"details 409 no body", endpointAccountDetails, 409, ``, ErrConsentExpired},
		{"409 non-string status falls to fallback", endpointAccountTransactions, 409, `{"status":409}`, ErrConsentExpired},
		{"409 null status falls to fallback", endpointAccountDetails, 409, `{"status":null}`, ErrConsentExpired},
		{"409 lowercase status falls to fallback", endpointAccountDetails, 409, `{"status":"processing"}`, ErrConsentExpired},
		{"409 odd summary keeps status", endpointAccountDetails, 409, `{"summary":7,"status":"PROCESSING"}`, ErrBankUnavailable},
		{"409 elsewhere is malformed", endpointRequisitionRead, 409, processing, ErrMalformedResponse},
		{"transactions 400", endpointAccountTransactions, 400, `{}`, ErrUnsupportedPeriod},
		{"details 400 is malformed", endpointAccountDetails, 400, `{}`, ErrMalformedResponse},
		{"agreement 400", endpointAgreementCreate, 400, `{}`, ErrBankRejectedAccess},
		{"requisition 400", endpointRequisitionCreate, 400, `{}`, ErrBankRejectedAccess},
		{"500", endpointInstitutions, 500, ``, ErrBankUnavailable},
		{"502", endpointAccountTransactions, 502, ``, ErrBankUnavailable},
		{"503", endpointToken, 503, ``, ErrBankUnavailable},
		{"504", endpointRequisitionRead, 504, ``, ErrBankUnavailable},
		{"505 is malformed", endpointInstitutions, 505, ``, ErrMalformedResponse},
		{"418 is malformed", endpointInstitutions, 418, ``, ErrMalformedResponse},
		{"delete 400 is malformed", endpointRequisitionDelete, 400, ``, ErrMalformedResponse},
		{"delete 401 invalid token", endpointRequisitionDelete, 401, invalidToken, ErrInvalidCredential},
		{"delete 500", endpointRequisitionDelete, 500, ``, ErrBankUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, _ := respondWith(t, tc.status, tc.body)
			client := NewClient(fixedToken("access"), ClientConfig{BaseURL: server.URL})
			err := client.call(context.Background(), tc.kind, http.MethodGet, "/api/v2/x/", nil, nil, nil)
			if !errors.Is(err, tc.want) {
				t.Fatalf("status %d: got %v, want %v", tc.status, err, tc.want)
			}
			if err != nil && err != tc.want { //nolint:errorlint // The classification must return the bare sentinel, not a wrap of it.
				t.Fatalf("error is not the bare sentinel: %#v", err)
			}
		})
	}
}

func TestRequisitionDeleteConfirmsOn200And404(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusNotFound} {
		server, _ := respondWith(t, status, `{"summary":"Whatever"}`)
		client := NewClient(fixedToken("access"), ClientConfig{BaseURL: server.URL})
		err := client.call(context.Background(), endpointRequisitionDelete, http.MethodDelete, "/api/v2/requisitions/r/", nil, nil, nil)
		if err != nil {
			t.Fatalf("delete %d: %v", status, err)
		}
	}
}

func TestRequestHeadersAndBearer(t *testing.T) {
	server, last := respondWith(t, 200, `{"ok":true}`)
	client := NewClient(fixedToken("access-1"), ClientConfig{BaseURL: server.URL + "/"})
	var out struct{ OK bool }
	if err := client.call(context.Background(), endpointInstitutions, http.MethodGet, "/api/v2/institutions/", map[string][]string{"country": {"LU"}}, nil, &out); err != nil {
		t.Fatal(err)
	}
	if !out.OK {
		t.Fatal("body was not decoded")
	}
	if got := last.Header.Get("Authorization"); got != "Bearer access-1" {
		t.Fatalf("authorization = %q", got)
	}
	if last.Header.Get("Accept") != "application/json" || last.Header.Get("User-Agent") != "lnbridge" {
		t.Fatalf("headers = %v", last.Header)
	}
	if last.URL.Path != "/api/v2/institutions/" || last.URL.Query().Get("country") != "LU" {
		t.Fatalf("url = %v", last.URL)
	}
	if last.Header.Get("Content-Type") != "" {
		t.Fatal("a bodiless request must not declare a content type")
	}

	if err := client.call(context.Background(), endpointToken, http.MethodPost, "/api/v2/token/new/", nil, []byte(`{}`), nil); err != nil {
		t.Fatal(err)
	}
	if last.Header.Get("Authorization") != "" {
		t.Fatal("the token endpoint must not carry a bearer")
	}
	if last.Header.Get("Content-Type") != "application/json" {
		t.Fatal("a body must declare JSON")
	}
}

func TestTokenSourceFailureIsReturnedUntouchedAndSendsNothing(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	defer server.Close()
	client := NewClient(failingToken{ErrInvalidCredential}, ClientConfig{BaseURL: server.URL})
	err := client.call(context.Background(), endpointInstitutions, http.MethodGet, "/x", nil, nil, nil)
	if !errors.Is(err, ErrInvalidCredential) || calls != 0 {
		t.Fatalf("err = %v, calls = %d", err, calls)
	}
	missing := NewClient(nil, ClientConfig{BaseURL: server.URL})
	if err := missing.call(context.Background(), endpointInstitutions, http.MethodGet, "/x", nil, nil, nil); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("nil source: %v", err)
	}
}

func TestOffOriginRedirectIsRefused(t *testing.T) {
	other := 0
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { other++ }))
	defer elsewhere.Close()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, elsewhere.URL+"/steal", http.StatusFound)
	}))
	defer server.Close()
	client := NewClient(fixedToken("access"), ClientConfig{BaseURL: server.URL})
	err := client.call(context.Background(), endpointInstitutions, http.MethodGet, "/x", nil, nil, nil)
	if !errors.Is(err, ErrMalformedResponse) || other != 0 {
		t.Fatalf("err = %v, off-origin hits = %d", err, other)
	}
	if banking.FailureClass(err) != "malformed_response" {
		t.Fatalf("class = %s", banking.FailureClass(err))
	}
}

func TestSameOriginRedirectIsFollowed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/start" {
			http.Redirect(writer, request, "/final", http.StatusFound)
			return
		}
		_, _ = writer.Write([]byte(`{}`))
	}))
	defer server.Close()
	client := NewClient(fixedToken("access"), ClientConfig{BaseURL: server.URL})
	var out map[string]any
	if err := client.call(context.Background(), endpointInstitutions, http.MethodGet, "/start", nil, nil, &out); err != nil {
		t.Fatal(err)
	}
}

func TestCallerRedirectPolicyCannotUndoTheOriginBoundary(t *testing.T) {
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer elsewhere.Close()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/start" {
			http.Redirect(writer, request, "/next", http.StatusFound)
		}
	}))
	defer server.Close()
	// A caller policy that retargets the request elsewhere is caught by the re-check.
	httpClient := &http.Client{CheckRedirect: func(request *http.Request, _ []*http.Request) error {
		target := *request.URL
		target.Scheme, target.Host = "http", strings.TrimPrefix(elsewhere.URL, "http://")
		request.URL = &target
		return nil
	}}
	client := NewClient(fixedToken("access"), ClientConfig{BaseURL: server.URL, HTTPClient: httpClient})
	err := client.call(context.Background(), endpointInstitutions, http.MethodGet, "/start", nil, nil, nil)
	if !errors.Is(err, ErrMalformedResponse) {
		t.Fatalf("err = %v", err)
	}
}

func TestOversizeBodyIsRejectedNotTruncated(t *testing.T) {
	server, _ := respondWith(t, 200, strings.Repeat("a", 65))
	client := NewClient(fixedToken("access"), ClientConfig{BaseURL: server.URL, MaxResponseBytes: 64})
	err := client.call(context.Background(), endpointInstitutions, http.MethodGet, "/x", nil, nil, &struct{}{})
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("err = %v", err)
	}
	// The cap applies to error bodies too.
	big, _ := respondWith(t, 500, strings.Repeat("a", 65))
	client = NewClient(fixedToken("access"), ClientConfig{BaseURL: big.URL, MaxResponseBytes: 64})
	if err := client.call(context.Background(), endpointInstitutions, http.MethodGet, "/x", nil, nil, nil); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("error body: %v", err)
	}
	// Exactly at the cap is accepted.
	exact, _ := respondWith(t, 200, `{"k":"`+strings.Repeat("a", 64-8)+`"}`)
	client = NewClient(fixedToken("access"), ClientConfig{BaseURL: exact.URL, MaxResponseBytes: 64})
	if err := client.call(context.Background(), endpointInstitutions, http.MethodGet, "/x", nil, nil, &struct{}{}); err != nil {
		t.Fatalf("at cap: %v", err)
	}
}

func TestDefaultCapIsSixteenMiB(t *testing.T) {
	client := NewClient(nil, ClientConfig{})
	if client.maxResponseBytes != 16<<20 || client.origin != "https://bankaccountdata.gocardless.com" {
		t.Fatalf("defaults: cap %d origin %s", client.maxResponseBytes, client.origin)
	}
	if client.httpClient.Timeout.Seconds() != 30 {
		t.Fatalf("timeout = %v", client.httpClient.Timeout)
	}
	fallback := NewClient(nil, ClientConfig{BaseURL: "://nope"})
	if fallback.baseURL != DefaultBaseURL {
		t.Fatalf("unusable base URL did not fall back: %s", fallback.baseURL)
	}
}

func TestMalformedSuccessBodyIsMalformed(t *testing.T) {
	for _, body := range []string{`{`, ``, `<html>`, `[1,2`} {
		server, _ := respondWith(t, 200, body)
		client := NewClient(fixedToken("access"), ClientConfig{BaseURL: server.URL})
		var out map[string]any
		err := client.call(context.Background(), endpointInstitutions, http.MethodGet, "/x", nil, nil, &out)
		if !errors.Is(err, ErrMalformedResponse) {
			t.Fatalf("body %q: %v", body, err)
		}
	}
}

func TestNoResponseIsNetwork(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := server.URL
	server.Close()
	client := NewClient(fixedToken("access"), ClientConfig{BaseURL: url})
	err := client.call(context.Background(), endpointInstitutions, http.MethodGet, "/x", nil, nil, nil)
	if !errors.Is(err, ErrNetwork) {
		t.Fatalf("err = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := client.call(ctx, endpointInstitutions, http.MethodGet, "/x", nil, nil, nil); !errors.Is(err, ErrNetwork) {
		t.Fatalf("cancelled: %v", err)
	}
}

func TestProviderBodyNeverAppearsInAnyReturnedError(t *testing.T) {
	const secret = "SECRET-ACCOUNT-DETAIL-IBAN-LU280019400644750000"
	bodies := []string{
		`{"summary":"` + secret + `","detail":"` + secret + `","type":"` + secret + `","status":"` + secret + `"}`,
		`{"summary":"Invalid token","detail":"` + secret + `"}`,
		secret,
	}
	statuses := []int{400, 401, 402, 403, 404, 409, 429, 500, 502, 418}
	kinds := []endpointKind{
		endpointToken, endpointInstitutions, endpointAgreementCreate, endpointRequisitionCreate,
		endpointRequisitionRead, endpointRequisitionDelete, endpointAccountMetadata,
		endpointAccountDetails, endpointAccountTransactions,
	}
	for _, body := range bodies {
		for _, status := range statuses {
			server, _ := respondWith(t, status, body)
			client := NewClient(fixedToken("access"), ClientConfig{BaseURL: server.URL})
			for _, kind := range kinds {
				err := client.call(context.Background(), kind, http.MethodGet, "/x", nil, nil, nil)
				if err != nil && (strings.Contains(err.Error(), secret) || strings.Contains(banking.FailureClass(err), secret)) {
					t.Fatalf("kind %d status %d leaked provider text: %v", kind, status, err)
				}
			}
		}
	}
	server, _ := respondWith(t, 200, `{"summary":"`+secret+`"`)
	client := NewClient(fixedToken("access"), ClientConfig{BaseURL: server.URL})
	if err := client.call(context.Background(), endpointInstitutions, http.MethodGet, "/x", nil, nil, &struct{}{}); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("decode failure leaked: %v", err)
	}
}

func TestOnlyAnUnauthorizedAnswerDropsTheCachedToken(t *testing.T) {
	t.Parallel()
	for status, wantMints := range map[int32]int32{401: 2, 403: 1, 404: 1, 500: 1} {
		var mints, answer atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if request.URL.Path == "/api/v2/token/new/" {
				mints.Add(1)
				_, _ = writer.Write([]byte(goodToken))
				return
			}
			writer.WriteHeader(int(answer.Load()))
		}))
		config := ClientConfig{BaseURL: server.URL}
		client := NewClient(NewTokenManager(NewClient(nil, config), fixedSecrets, nil), config)

		answer.Store(status)
		if err := client.call(context.Background(), endpointAccountMetadata, http.MethodGet, "/x", nil, nil, nil); err == nil {
			t.Fatalf("status %d: the call succeeded", status)
		}
		answer.Store(200)
		if err := client.call(context.Background(), endpointAccountMetadata, http.MethodGet, "/x", nil, nil, nil); err != nil {
			t.Fatalf("status %d: the follow-up call failed: %v", status, err)
		}
		if got := mints.Load(); got != wantMints {
			t.Fatalf("status %d: minted %d tokens, want %d", status, got, wantMints)
		}
		server.Close()
	}
}

func TestUnauthorizedStillClassifiesAsCredentialsAndIsNotRetried(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/api/v2/token/new/" {
			_, _ = writer.Write([]byte(goodToken))
			return
		}
		requests.Add(1)
		writer.WriteHeader(http.StatusUnauthorized)
		_, _ = writer.Write([]byte(`{"summary":"Invalid token"}`))
	}))
	defer server.Close()
	config := ClientConfig{BaseURL: server.URL}
	client := NewClient(NewTokenManager(NewClient(nil, config), fixedSecrets, nil), config)

	err := client.call(context.Background(), endpointAccountMetadata, http.MethodGet, "/x", nil, nil, nil)
	if !errors.Is(err, ErrInvalidCredential) || requests.Load() != 1 {
		t.Fatalf("err = %v after %d requests", err, requests.Load())
	}
}
