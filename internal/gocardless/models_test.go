package gocardless

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

// The fixtures below are transcribed from the examples in the Bank Account Data OpenAPI
// specification (fetched 23 October 2026), with the placeholder "string" values replaced by
// plausible ones.

const institutionsFixture = `[{"id":"N26_NTSBDEB1","name":"N26 Bank","bic":"NTSBDEB1",
"transaction_total_days":"90","countries":["GB","NO","SE","FI","DK"],
"logo":"https://cdn-logos.gocardless.com/ais/N26_SANDBOX_NTSBDEB1.png",
"supported_features":["account_selection","business_accounts"],"identification_codes":[],
"max_access_valid_for_days":"180"}]`

const detailsFixture = `{"account":{"resourceId":"res-1","iban":"LU280019400644750000","currency":"EUR",
"ownerName":"Jane Doe","name":"Main account","product":"Current","cashAccountType":"CACC",
"additionalAccountData":{"secondaryIdentification":"x"}}}`

const transactionsFixture = `{"transactions":{"booked":[{"transactionId":"t1","debtorName":"Acme",
"debtorAccount":{"iban":"LU280019400644750000"},"transactionAmount":{"currency":"EUR","amount":"328.18"},
"bankTransactionCode":"PMNT","bookingDate":"2026-10-01","valueDate":"2026-10-02",
"remittanceInformationUnstructured":"Invoice 7"},{"transactionId":"t2",
"transactionAmount":{"currency":"EUR","amount":"-947.26"},"bookingDate":"2026-10-03",
"remittanceInformationUnstructured":"Rent"}],
"pending":[{"transactionAmount":{"currency":"EUR","amount":"99.20"},"valueDate":"2026-10-04",
"remittanceInformationUnstructured":"Hold"}]},"last_updated":"2026-10-23T12:00:00Z"}`

func TestInstitutionFixtureDecodesAndValidates(t *testing.T) {
	t.Parallel()
	var entries []json.RawMessage
	if err := json.Unmarshal([]byte(institutionsFixture), &entries); err != nil {
		t.Fatalf("decode: %v", err)
	}
	institutions, err := decodeInstitutions(entries)
	if err != nil || len(institutions) != len(entries) {
		t.Fatalf("decoded %d of %d: %v", len(institutions), len(entries), err)
	}
	got := institutions[0]
	total, totalOK := got.TransactionTotalDays.Value()
	maximum, maximumOK := got.MaxAccessValidDays.Value()
	if got.ID != "N26_NTSBDEB1" || got.BIC != "NTSBDEB1" || len(got.Countries) != 5 ||
		!totalOK || total != 90 || !maximumOK || maximum != 180 {
		t.Fatalf("institution = %+v", got)
	}
}

func TestInstitutionDayCountsAcceptStringsIntegersAndAbsence(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		input   string
		want    int64
		present bool
		wantErr bool
	}{
		{name: "string digits", input: `"90"`, want: 90, present: true},
		{name: "integer", input: `180`, want: 180, present: true},
		{name: "zero", input: `"0"`, want: 0, present: true},
		{name: "empty string", input: `""`},
		{name: "null", input: `null`},
		{name: "fraction", input: `90.5`, wantErr: true},
		{name: "exponent", input: `9e1`, wantErr: true},
		{name: "negative", input: `-1`, wantErr: true},
		{name: "signed string", input: `"+90"`, wantErr: true},
		{name: "words", input: `"ninety"`, wantErr: true},
		{name: "boolean", input: `true`, wantErr: true},
		{name: "object", input: `{}`, wantErr: true},
		{name: "huge", input: `"99999999999999999999"`, wantErr: true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			var days flexibleInt
			err := json.Unmarshal([]byte(testCase.input), &days)
			if testCase.wantErr {
				if err == nil {
					t.Fatalf("accepted %s", testCase.input)
				}

				return
			}
			value, present := days.Value()
			if err != nil || value != testCase.want || present != testCase.present {
				t.Fatalf("value = %d, present = %v, err = %v", value, present, err)
			}
		})
	}
}

func TestInstitutionRejectsMalformedEntries(t *testing.T) {
	t.Parallel()
	valid := Institution{ID: "A", Name: "Bank", Countries: []string{"LU"}}
	if err := valid.validate(); err != nil {
		t.Fatalf("valid institution rejected: %v", err)
	}
	mutations := map[string]func(*Institution){
		"empty id":        func(i *Institution) { i.ID = "" },
		"control id":      func(i *Institution) { i.ID = "A\x07" },
		"empty name":      func(i *Institution) { i.Name = "" },
		"control name":    func(i *Institution) { i.Name = "Ba\x00nk" },
		"long id":         func(i *Institution) { i.ID = strings.Repeat("a", 129) },
		"lower country":   func(i *Institution) { i.Countries = []string{"lu"} },
		"many countries":  func(i *Institution) { i.Countries = make([]string, maxInstitutionCountries+1) },
		"absurd days":     func(i *Institution) { i.TransactionTotalDays = flexibleInt{value: 1 << 40, present: true} },
		"invalid utf8":    func(i *Institution) { i.Name = "\xff\xfe" },
		"control in bic":  func(i *Institution) { i.BIC = "AB\x1bCD" },
		"oversize bic":    func(i *Institution) { i.BIC = strings.Repeat("B", 33) },
		"newline allowed": nil,
	}
	for name, mutate := range mutations {
		institution := valid
		if mutate == nil {
			institution.Name = "Two\nlines"
			if err := institution.validate(); err != nil {
				t.Fatalf("%s: rejected: %v", name, err)
			}

			continue
		}
		mutate(&institution)
		if err := institution.validate(); !errors.Is(err, banking.ErrMalformedResponse) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
}

func TestInstitutionListCapIsEnforced(t *testing.T) {
	t.Parallel()
	list := make([]json.RawMessage, maxInstitutions)
	for index := range list {
		list[index] = json.RawMessage(fmt.Sprintf(`{"id":"I%d","name":"Bank"}`, index))
	}
	if decoded, err := decodeInstitutions(list); err != nil || len(decoded) != maxInstitutions {
		t.Fatalf("a full catalog must decode: %d, %v", len(decoded), err)
	}
	list = append(list, json.RawMessage(`{"id":"extra","name":"Bank"}`))
	if _, err := decodeInstitutions(list); !errors.Is(err, banking.ErrMalformedResponse) {
		t.Fatalf("oversize catalog err = %v", err)
	}
	// The cap counts raw entries, so a catalog of undecodable ones is over the cap too.
	junk := make([]json.RawMessage, maxInstitutions+1)
	for index := range junk {
		junk[index] = json.RawMessage(`7`)
	}
	if _, err := decodeInstitutions(junk); !errors.Is(err, banking.ErrMalformedResponse) {
		t.Fatalf("oversize junk catalog err = %v", err)
	}
}

func TestAgreementAndRequisitionDecode(t *testing.T) {
	t.Parallel()
	var agreement Agreement
	agreementJSON := `{"id":"2dea1b84-97b0-4cb4-8805-302c227587c8","created":"2026-10-23T12:00:00Z",
"institution_id":"N26_NTSBDEB1","max_historical_days":180,"access_valid_for_days":30,
"access_scope":["balances","details","transactions"],"accepted":null}`
	if err := json.Unmarshal([]byte(agreementJSON), &agreement); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if err := agreement.validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if agreement.MaxHistoricalDays != 180 || agreement.AccessValidDays != 30 || agreement.Accepted != "" {
		t.Fatalf("agreement = %+v", agreement)
	}

	var requisition Requisition
	requisitionJSON := `{"id":"8126e9fb-93c9-4228-937c-68f0383c2df7","created":"2026-10-23T12:00:00Z",
"redirect":"https://x.example/gc/callback/t","status":"LN","institution_id":"N26_NTSBDEB1",
"agreement":"2dea1b84-97b0-4cb4-8805-302c227587c8","reference":"r","accounts":["a1","a2"],
"user_language":"EN","link":"https://ob.gocardless.com/psd2/start/x/N26_NTSBDEB1",
"ssn":null,"account_selection":false,"redirect_immediate":false}`
	if err := json.Unmarshal([]byte(requisitionJSON), &requisition); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if err := requisition.validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if requisition.Status != "LN" || len(requisition.Accounts) != 2 ||
		requisition.Link != "https://ob.gocardless.com/psd2/start/x/N26_NTSBDEB1" {
		t.Fatalf("requisition = %+v", requisition)
	}
}

func TestAgreementRejectsOutOfRangeDays(t *testing.T) {
	t.Parallel()
	base := Agreement{ID: "id", InstitutionID: "I", MaxHistoricalDays: 90, AccessValidDays: 90}
	if err := base.validate(); err != nil {
		t.Fatalf("valid agreement rejected: %v", err)
	}
	for _, mutate := range []func(*Agreement){
		func(a *Agreement) { a.MaxHistoricalDays = 0 },
		func(a *Agreement) { a.MaxHistoricalDays = 731 },
		func(a *Agreement) { a.AccessValidDays = 0 },
		func(a *Agreement) { a.AccessValidDays = -5 },
		func(a *Agreement) { a.ID = "" },
		func(a *Agreement) { a.InstitutionID = "I\x01" },
	} {
		agreement := base
		mutate(&agreement)
		if err := agreement.validate(); !errors.Is(err, banking.ErrMalformedResponse) {
			t.Fatalf("agreement %+v err = %v", agreement, err)
		}
	}
}

func TestRequisitionRejectsMalformedValues(t *testing.T) {
	t.Parallel()
	base := Requisition{ID: "id", Status: "CR", Accounts: []string{"a"}}
	if err := base.validate(); err != nil {
		t.Fatalf("valid requisition rejected: %v", err)
	}
	for name, mutate := range map[string]func(*Requisition){
		"empty id":         func(r *Requisition) { r.ID = "" },
		"long status":      func(r *Requisition) { r.Status = "TOOLONGSTATUS" },
		"control link":     func(r *Requisition) { r.Link = "https://x\x00" },
		"long link":        func(r *Requisition) { r.Link = strings.Repeat("a", maxLinkLength+1) },
		"empty account id": func(r *Requisition) { r.Accounts = []string{""} },
		"control account":  func(r *Requisition) { r.Accounts = []string{"a\x07"} },
		"too many accounts": func(r *Requisition) {
			r.Accounts = make([]string, maxAccounts+1)
			for index := range r.Accounts {
				r.Accounts[index] = "a"
			}
		},
	} {
		requisition := base
		mutate(&requisition)
		if err := requisition.validate(); !errors.Is(err, banking.ErrMalformedResponse) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
}

func TestAccountMetadataValidates(t *testing.T) {
	t.Parallel()
	var metadata AccountMetadata
	content := `{"id":"3fa85f64","created":"2026-10-23T12:00:00Z","last_accessed":"2026-10-23T12:00:00Z",
"iban":"LU280019400644750000","status":"READY","institution_id":"N26_NTSBDEB1","owner_name":"Jane"}`
	if err := json.Unmarshal([]byte(content), &metadata); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if err := metadata.validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if metadata.Status != "READY" || metadata.BBAN != "" {
		t.Fatalf("metadata = %+v", metadata)
	}
	metadata.IBAN = "LU\x0728"
	if err := metadata.validate(); !errors.Is(err, banking.ErrMalformedResponse) {
		t.Fatalf("control character err = %v", err)
	}
}

func TestAccountDetailsFixtureAndMissingOptionalFields(t *testing.T) {
	t.Parallel()
	var details AccountDetails
	if err := json.Unmarshal([]byte(detailsFixture), &details); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if err := details.validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if details.Account.IBAN != "LU280019400644750000" || details.Account.Name != "Main account" ||
		details.Account.Product != "Current" || details.Account.DisplayName != "" {
		t.Fatalf("details = %+v", details)
	}

	var empty AccountDetails
	if err := json.Unmarshal([]byte(`{"account":{}}`), &empty); err != nil || empty.validate() != nil {
		t.Fatalf("an account with no optional fields must validate: %v", err)
	}
	var missing AccountDetails
	if err := json.Unmarshal([]byte(`{}`), &missing); err != nil || missing.validate() != nil {
		t.Fatalf("a missing account object must still decode: %v", err)
	}
}

func TestAccountDetailsNeverDecodesOwnerName(t *testing.T) {
	t.Parallel()
	encoded, err := json.Marshal(DetailsAccount{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(encoded)), "owner") {
		t.Fatalf("the details model must not carry an owner field: %s", encoded)
	}
}

func TestAccountDetailsRejectsControlCharactersAndOversizeText(t *testing.T) {
	t.Parallel()
	for name, mutate := range map[string]func(*DetailsAccount){
		"iban control":    func(a *DetailsAccount) { a.IBAN = "LU\x0028" },
		"scan control":    func(a *DetailsAccount) { a.SCAN = "12\x1b34" },
		"name control":    func(a *DetailsAccount) { a.Name = "Main\x00" },
		"name long":       func(a *DetailsAccount) { a.Name = strings.Repeat("n", maxDisplayText+1) },
		"product control": func(a *DetailsAccount) { a.Product = "\x07" },
		"currency long":   func(a *DetailsAccount) { a.Currency = strings.Repeat("E", 17) },
		"resource long":   func(a *DetailsAccount) { a.ResourceID = strings.Repeat("r", maxIdentifierLength+1) },
	} {
		details := AccountDetails{}
		mutate(&details.Account)
		if err := details.validate(); !errors.Is(err, banking.ErrMalformedResponse) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	// An unusable currency is the account builder's concern, not a malformed response.
	odd := AccountDetails{Account: DetailsAccount{Currency: "eur"}}
	if err := odd.validate(); err != nil {
		t.Fatalf("a lower-case currency must pass model validation: %v", err)
	}
}

func TestTransactionsFixtureDecodes(t *testing.T) {
	t.Parallel()
	var page Transactions
	if err := json.Unmarshal([]byte(transactionsFixture), &page); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if err := page.validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	booked := page.Booked()
	if len(booked) != 2 || page.PendingCount() != 1 {
		t.Fatalf("booked = %d, pending = %d", len(booked), page.PendingCount())
	}
	first, second := booked[0], booked[1]
	if first.TransactionAmount.Amount != "328.18" || first.TransactionAmount.Currency != "EUR" ||
		first.DebtorName != "Acme" || first.BookingDate != "2026-10-01" || first.ValueDate != "2026-10-02" ||
		first.RemittanceInformationUnstructured != "Invoice 7" {
		t.Fatalf("first = %+v", first)
	}
	if second.TransactionAmount.Amount != "-947.26" || second.ValueDate != "" || second.EntryReference != "" {
		t.Fatalf("second = %+v", second)
	}
}

func TestTransactionAmountAcceptsNumbersAsLiteralText(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		`{"amount":"12.50","currency":"EUR"}`:                              "12.50",
		`{"amount":12.50,"currency":"EUR"}`:                                "12.50",
		`{"amount":-0.00,"currency":"EUR"}`:                                "-0.00",
		`{"amount":100,"currency":"EUR"}`:                                  "100",
		`{"amount":1.10,"currency":"EUR"}`:                                 "1.10",
		`{"amount":0.1000000000000000055511151231257827,"currency":"EUR"}`: "0.1000000000000000055511151231257827",
		`{"amount":null,"currency":"EUR"}`:                                 "",
		`{"currency":"EUR"}`:                                               "",
	}
	for input, want := range cases {
		var amount TransactionAmount
		if err := json.Unmarshal([]byte(input), &amount); err != nil {
			t.Fatalf("%s: %v", input, err)
		}
		if string(amount.Amount) != want {
			t.Fatalf("%s: amount = %q, want %q", input, amount.Amount, want)
		}
	}
	for _, input := range []string{
		`{"amount":true}`, `{"amount":{}}`, `{"amount":[1]}`, `{"amount":"\u00"}`,
	} {
		var amount TransactionAmount
		if err := json.Unmarshal([]byte(input), &amount); err == nil {
			t.Fatalf("accepted %s", input)
		}
	}
}

func TestTransactionsToleratesMissingListsAndUnknownFields(t *testing.T) {
	t.Parallel()
	var page Transactions
	content := `{"transactions":{"booked":[{"transactionAmount":{"amount":"1.00","currency":"EUR"},
"somethingNew":{"deep":[1,2,3]},"balanceAfterTransaction":{"balanceAmount":{"amount":"5"}}}]},"x":1}`
	if err := json.Unmarshal([]byte(content), &page); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if err := page.validate(); err != nil || len(page.Booked()) != 1 || page.PendingCount() != 0 {
		t.Fatalf("page = %+v, err = %v", page, err)
	}
	var none Transactions
	if err := json.Unmarshal([]byte(`{}`), &none); err != nil || none.validate() != nil || len(none.Booked()) != 0 {
		t.Fatalf("an empty response must decode to no rows: %v", err)
	}
}

func TestTransactionsRowCapCountsBookedAndPending(t *testing.T) {
	t.Parallel()
	page := Transactions{Transactions: transactionLists{
		Booked:  make([]Transaction, maxTransactions-10),
		Pending: make([]Transaction, 10),
	}}
	if err := page.validate(); err != nil {
		t.Fatalf("exactly at the cap must validate: %v", err)
	}
	page.Transactions.Pending = make([]Transaction, 11)
	if err := page.validate(); !errors.Is(err, banking.ErrMalformedResponse) {
		t.Fatalf("over the cap err = %v", err)
	}
}

func TestTransactionsKeepControlCharactersForNormalization(t *testing.T) {
	t.Parallel()
	// Row content is judged during normalization, where an unrepresentable row is counted; the
	// model must not fail a whole account over one bad remittance line.
	var page Transactions
	content := `{"transactions":{"booked":[{"transactionAmount":{"amount":"1.00","currency":"EUR"},
"remittanceInformationUnstructured":"bad\u0007text"}]}}`
	if err := json.Unmarshal([]byte(content), &page); err != nil || page.validate() != nil {
		t.Fatalf("decode/validate: %v", err)
	}
	if !strings.Contains(page.Booked()[0].RemittanceInformationUnstructured, "\x07") {
		t.Fatal("the control character must survive decoding")
	}
}

func TestErrorBodyDecodesDocumentedShapes(t *testing.T) {
	t.Parallel()
	cases := []struct {
		input   string
		summary string
		status  string
		code    int
	}{
		{`{"summary":"Invalid token","detail":"Token is invalid or expired","status_code":401}`, "Invalid token", "", 401},
		{`{"summary":"Payment Required","detail":"Free usage limit exceeded","status_code":402}`, "Payment Required", "", 402},
		{`{"id":"x","created":"c","iban":"string","status":"PROCESSING"}`, "", "PROCESSING", 0},
		{`{"summary":"Couldn't update account details","type":"AccessExpiredError","status_code":401}`, "Couldn't update account details", "", 401},
	}
	for _, testCase := range cases {
		var body errorBody
		if err := json.Unmarshal([]byte(testCase.input), &body); err != nil {
			t.Fatalf("%s: %v", testCase.input, err)
		}
		if body.Summary != testCase.summary || body.Status != testCase.status || body.StatusCode != testCase.code {
			t.Fatalf("%s: body = %+v", testCase.input, body)
		}
	}
}

func TestRequestsEncodeOpenAPIFieldNames(t *testing.T) {
	t.Parallel()
	agreement, err := json.Marshal(agreementRequest{
		InstitutionID: "I", MaxHistoricalDays: 90, AccessValidDays: 90,
		AccessScope: []string{"balances", "details", "transactions"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"institution_id":"I"`, `"max_historical_days":90`, `"access_valid_for_days":90`, `"access_scope":["balances","details","transactions"]`} {
		if !strings.Contains(string(agreement), key) {
			t.Fatalf("agreement request %s lacks %s", agreement, key)
		}
	}
	requisition, err := json.Marshal(requisitionRequest{Redirect: "https://x/gc/callback/t", InstitutionID: "I", Agreement: "a"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(requisition), "reference") || strings.Contains(string(requisition), "user_language") ||
		!strings.Contains(string(requisition), `"redirect":"https://x/gc/callback/t"`) {
		t.Fatalf("requisition request = %s", requisition)
	}
}
