package gocardless

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

func TestAccountAliasVectors(t *testing.T) {
	metadata := AccountMetadata{IBAN: "lu28 0019 4006 4475 0000", BBAN: "0019400644750000"}
	details := AccountDetails{Account: DetailsAccount{
		IBAN: "LU280019400644750000", BBAN: " 0019 4006 4475 0000 ", SCAN: "1234 5678", MSISDN: "352 621 123 456",
		MaskedPAN: " 411111******1111 ", ResourceID: " Res 1 ",
	}}
	want := []string{
		"fce6a61d08a6ea8cc5cfff24d1b781187c06cd3f402edbcb863c5e5dd6a43e1f",
		"997aa0cefeb4fd3903ae95cf5a2a32f1a9954ecce36d7fd83a19ca091bb34bac",
		"1a40d37017ca102b463cbcd51464714cfaa24e01c33b9cb1fd14cd8ad050fd38",
		"025324c7006bcc6256970d468f63409d262057e3a1b249c627ea2209ef3c48c1",
		"2c119e2c0ade12a92e3793a77fe4a9375a80a6ebb6987daa470aca1c31287768",
		"0ec340bb6cac3894755dc6a307ea92ce2ff50380f3c89a598f8026ddb6abeb4b",
	}
	account := buildAccount("acc-1", metadata, details)
	if !reflect.DeepEqual(account.Aliases, want) {
		t.Fatalf("aliases = %v", account.Aliases)
	}
	if account.PrimaryAlias != want[0] || account.UID != "acc-1" {
		t.Fatalf("account = %+v", account)
	}
}

func TestAccountPrimaryAliasFallsBackToTheFirstAlias(t *testing.T) {
	account := buildAccount("a", AccountMetadata{}, AccountDetails{Account: DetailsAccount{MaskedPAN: "411111******1111"}})
	if account.PrimaryAlias != "2c119e2c0ade12a92e3793a77fe4a9375a80a6ebb6987daa470aca1c31287768" || len(account.Aliases) != 1 {
		t.Fatalf("account = %+v", account)
	}
	if bare := buildAccount("a", AccountMetadata{}, AccountDetails{}); bare.PrimaryAlias != "" || len(bare.Aliases) != 0 {
		t.Fatalf("bare = %+v", bare)
	}
}

func TestAccountCurrencyRule(t *testing.T) {
	for currency, want := range map[string]string{
		"EUR": "EUR", "eur": "XXX", "EU": "XXX", "EURO": "XXX", "": "XXX", "E1R": "XXX", " EUR": "XXX",
	} {
		got := buildAccount("a", AccountMetadata{}, AccountDetails{Account: DetailsAccount{Currency: currency}}).Currency
		if got != want {
			t.Fatalf("currency %q = %q, want %q", currency, got, want)
		}
	}
}

func TestAccountDisplayNameFallbacks(t *testing.T) {
	iban := "LU280019400644750000"
	cases := []struct {
		name    string
		account DetailsAccount
		want    string
	}{
		{"name", DetailsAccount{Name: " Main ", DisplayName: "D", Product: "P", IBAN: iban}, "Main"},
		{"display name", DetailsAccount{DisplayName: "D", Product: "P", IBAN: iban}, "D"},
		{"product", DetailsAccount{Product: "P", IBAN: iban}, "P"},
		{"masked iban", DetailsAccount{IBAN: iban}, "LU •••• 0000"},
		{"masked bban", DetailsAccount{BBAN: "0019400644750000"}, "•••• 0000"},
		{"masked pan", DetailsAccount{MaskedPAN: "4111 **** 1111"}, "4111 **** 1111"},
		{"currency", DetailsAccount{Currency: "EUR"}, "EUR account"},
		{"nothing", DetailsAccount{}, "Account"},
		{"unknown currency", DetailsAccount{Currency: "euro"}, "Account"},
	}
	for _, tc := range cases {
		if got := buildAccount("a", AccountMetadata{}, AccountDetails{Account: tc.account}).Name; got != tc.want {
			t.Fatalf("%s: name = %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := buildAccount("a", AccountMetadata{}, AccountDetails{Account: DetailsAccount{IBAN: iban}}).MaskedIdentifier; got != "LU •••• 0000" {
		t.Fatalf("masked = %q", got)
	}
}

func TestCompleteAuthorizationWaitsForReadyAccounts(t *testing.T) {
	f := startedFixture(t)
	f.service.pollInterval = time.Millisecond
	f.mock.metadata = []string{
		`{"id":"acc-1","status":"PROCESSING","institution_id":"BANK_LU"}`,
		`{"id":"acc-1","status":"DISCOVERED","institution_id":"BANK_LU"}`,
		`{"id":"acc-1","status":"READY","iban":"LU280019400644750000","institution_id":"BANK_LU"}`,
	}
	_, err := f.service.CompleteAuthorization(context.Background(), callbackState)
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if f.mock.metadataCalls != 3 {
		t.Fatalf("metadata calls = %d", f.mock.metadataCalls)
	}
	details := 0
	for _, request := range f.mock.seen() {
		if request == "GET /api/v2/accounts/acc-1/details/" {
			details++
		}
	}
	if details != 1 || len(f.deletes()) != 0 {
		t.Fatalf("details = %d deletes = %v", details, f.deletes())
	}
}

func TestCompleteAuthorizationReadinessTimeoutDeletesTheRequisition(t *testing.T) {
	f := startedFixture(t)
	f.service.pollInterval = time.Millisecond
	f.mock.metadata = []string{`{"id":"acc-1","status":"PROCESSING","institution_id":"BANK_LU"}`}
	// The readiness wait ends while the account is still PROCESSING. Ending it from the first
	// metadata read, rather than with a short wall-clock deadline, keeps the claim and requisition
	// read ahead of it from running out of time on a loaded machine.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var once sync.Once
	f.mock.onMetadata = func() { once.Do(cancel) }
	if _, err := f.service.CompleteAuthorization(ctx, callbackState); !errors.Is(err, ErrBankUnavailable) {
		t.Fatalf("err = %v", err)
	}
	if got := f.deletes(); len(got) != 1 || got[0] != "DELETE /api/v2/requisitions/req-1/" {
		t.Fatalf("deletes = %v", got)
	}
}

func TestCompleteAuthorizationPollingStopsBeforeTheCompletionDeadline(t *testing.T) {
	f := startedFixture(t)
	f.service.pollInterval = time.Millisecond
	// The polling budget is 300 ms; the reserve behind it is what the details read and persistence
	// would still have.
	f.service.completionTimeout = completionReserve + 300*time.Millisecond
	f.mock.metadata = []string{`{"id":"acc-1","status":"PROCESSING","institution_id":"BANK_LU"}`}

	started := time.Now()
	_, err := f.service.CompleteAuthorization(context.Background(), callbackState)
	if !errors.Is(err, ErrBankUnavailable) {
		t.Fatalf("err = %v", err)
	}
	if elapsed := time.Since(started); elapsed > f.service.completionTimeout-completionReserve/2 {
		t.Fatalf("polling used the reserve: returned after %v of %v", elapsed, f.service.completionTimeout)
	}
	if got := f.deletes(); len(got) != 1 || got[0] != "DELETE /api/v2/requisitions/req-1/" {
		t.Fatalf("deletes = %v", got)
	}
}

func TestCompleteAuthorizationAccountFailures(t *testing.T) {
	cases := []struct {
		name     string
		metadata string
		code     int
		details  string
		dcode    int
		want     error
	}{
		{"error status", `{"id":"acc-1","status":"ERROR"}`, 200, "", 0, ErrConsentExpired},
		{"suspended", `{"id":"acc-1","status":"SUSPENDED"}`, 200, "", 0, ErrConsentExpired},
		{"expired", `{"id":"acc-1","status":"EXPIRED"}`, 200, "", 0, ErrConsentExpired},
		{"metadata 404", ``, 404, "", 0, ErrConsentExpired},
		{"other account", `{"id":"acc-9","status":"READY"}`, 200, "", 0, ErrMalformedResponse},
		{"other institution", `{"id":"acc-1","status":"READY","institution_id":"OTHER"}`, 200, "", 0, ErrMalformedResponse},
		{"details 409", "", 0, `{"status":"SUSPENDED"}`, 409, ErrConsentExpired},
		{"details 409 processing", "", 0, `{"status":"PROCESSING"}`, 409, ErrBankUnavailable},
		{"details 429", "", 0, `{}`, 429, ErrRateLimited},
		{"details malformed", "", 0, `{"account":`, 200, ErrMalformedResponse},
	}
	for _, tc := range cases {
		f := startedFixture(t)
		f.service.pollInterval = time.Millisecond
		if tc.metadata != "" || tc.code != 0 {
			f.mock.metadata, f.mock.metadataCode = []string{tc.metadata}, tc.code
		}
		if tc.dcode != 0 {
			f.mock.details, f.mock.detailsStatus = tc.details, tc.dcode
		}
		if _, err := f.service.CompleteAuthorization(context.Background(), callbackState); !errors.Is(err, tc.want) {
			t.Fatalf("%s: err = %v", tc.name, err)
		}
		if got := f.deletes(); len(got) != 1 || got[0] != "DELETE /api/v2/requisitions/req-1/" {
			t.Fatalf("%s: deletes = %v", tc.name, got)
		}
	}
}

func TestAccountsForPreparesEveryAccountInOrder(t *testing.T) {
	f := startedFixture(t)
	claimed := banking.ClaimedState{InstitutionID: "BANK_LU"}
	accounts, err := f.service.accountsFor(context.Background(), claimed, Requisition{Accounts: []string{"acc-1", "acc-1"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 2 || accounts[0].UID != "acc-1" || accounts[1].UID != "acc-1" || accounts[0].Name != "Current" {
		t.Fatalf("accounts = %+v", accounts)
	}
	if strings.Contains(accounts[0].Name, "LU28") {
		t.Fatal("name leaks the IBAN")
	}
}
