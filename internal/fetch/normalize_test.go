package fetch

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gocardless"
)

const testAccountKey = "3f0a1e5c-9d64-4c1b-8a77-2f5c9b0c6d21"

// testBankName is the connection bank name the normalization tests run under; no fixture counterparty equals it.
const testBankName = "Test Bank"

func sourceTransaction() eb.Transaction {
	return eb.Transaction{
		EntryReference:        "REF-1",
		Amount:                eb.TransactionAmount{Amount: "12.34", Currency: "EUR"},
		CreditDebitIndicator:  "DBIT",
		Status:                "BOOK",
		BookingDate:           "2026-08-01",
		ValueDate:             "2026-08-02",
		RemittanceInformation: []string{" CARD PURCHASE ", "", "Coffee"},
		Creditor:              eb.TransactionParty{Name: " Grocery Store "},
		Debtor:                eb.TransactionParty{Name: "Salary Payer"},
	}
}

func TestNormalizeMapsABookedDebit(t *testing.T) {
	t.Parallel()
	content, err := normalize(testAccountKey, testBankName, sourceTransaction())
	if err != nil {
		t.Fatal(err)
	}
	if content.EntryReference == nil || *content.EntryReference != "REF-1" {
		t.Fatalf("entry reference = %v", content.EntryReference)
	}
	if content.BookingDate != "2026-08-01" || content.ValueDate == nil || *content.ValueDate != "2026-08-02" {
		t.Fatalf("dates = %s / %v", content.BookingDate, content.ValueDate)
	}
	if content.Amount != "12.34" || content.Currency != "EUR" || content.CreditDebit != "debit" {
		t.Fatalf("money = %+v", content)
	}
	if content.Status != "booked" {
		t.Fatalf("status = %q", content.Status)
	}
	if len(content.RemittanceInformation) != 2 ||
		content.RemittanceInformation[0] != "CARD PURCHASE" ||
		content.RemittanceInformation[1] != "Coffee" {
		t.Fatalf("remittance = %q", content.RemittanceInformation)
	}
	// Money out names the creditor.
	if content.CounterpartyName == nil || *content.CounterpartyName != "Grocery Store" {
		t.Fatalf("counterparty = %v", content.CounterpartyName)
	}
	if err := content.Validate(); err != nil {
		t.Fatalf("normalized content is not exportable: %v", err)
	}
}

func TestNormalizeNamesTheDebtorOnCredits(t *testing.T) {
	t.Parallel()
	source := sourceTransaction()
	source.CreditDebitIndicator = "crdt"
	content, err := normalize(testAccountKey, testBankName, source)
	if err != nil {
		t.Fatal(err)
	}
	if content.CreditDebit != "credit" {
		t.Fatalf("direction = %q", content.CreditDebit)
	}
	if content.CounterpartyName == nil || *content.CounterpartyName != "Salary Payer" {
		t.Fatalf("counterparty = %v", content.CounterpartyName)
	}
}

func TestNormalizeStatusHandling(t *testing.T) {
	t.Parallel()
	// An absent status means booked: several connectors omit the field and return booked rows only.
	missing := sourceTransaction()
	missing.Status = ""
	if _, err := normalize(testAccountKey, testBankName, missing); err != nil {
		t.Fatalf("missing status error = %v", err)
	}
	pending := sourceTransaction()
	pending.Status = "PDNG"
	if _, err := normalize(testAccountKey, testBankName, pending); !errors.Is(err, errNotBooked) {
		t.Fatalf("pending status error = %v", err)
	}
}

func TestNormalizeDateFallbackChain(t *testing.T) {
	t.Parallel()
	valueOnly := sourceTransaction()
	valueOnly.BookingDate = ""
	content, err := normalize(testAccountKey, testBankName, valueOnly)
	if err != nil || content.BookingDate != "2026-08-02" {
		t.Fatalf("value-date fallback = %q, %v", content.BookingDate, err)
	}
	// Some connectors send only a transaction date.
	transactionOnly := sourceTransaction()
	transactionOnly.BookingDate = ""
	transactionOnly.ValueDate = ""
	transactionOnly.TransactionDate = "2026-08-03"
	content, err = normalize(testAccountKey, testBankName, transactionOnly)
	if err != nil || content.BookingDate != "2026-08-03" {
		t.Fatalf("transaction-date fallback = %q, %v", content.BookingDate, err)
	}
	if content.ValueDate != nil {
		t.Fatalf("value date = %v, want nil", content.ValueDate)
	}
	undated := sourceTransaction()
	undated.BookingDate = ""
	undated.ValueDate = ""
	if _, err := normalize(testAccountKey, testBankName, undated); !errors.Is(err, errUnusable) {
		t.Fatalf("undated error = %v", err)
	}
}

func TestNormalizeSeparatesSignFromMagnitude(t *testing.T) {
	t.Parallel()
	for input, want := range map[string]string{
		"12.34":   "12.34",
		"-12.34":  "12.34",
		"+12.34":  "12.34",
		" 12.34 ": "12.34",
		"0":       "0",
	} {
		source := sourceTransaction()
		source.Amount.Amount = input
		content, err := normalize(testAccountKey, testBankName, source)
		if err != nil || content.Amount != want {
			t.Fatalf("amount %q = %q, %v, want %q", input, content.Amount, err, want)
		}
	}
	for _, invalid := range []string{"", "abc", "1,5", "1.2.3", "--1"} {
		source := sourceTransaction()
		source.Amount.Amount = invalid
		if _, err := normalize(testAccountKey, testBankName, source); !errors.Is(err, errUnusable) {
			t.Fatalf("amount %q error = %v", invalid, err)
		}
	}
}

func TestNormalizeRejectsRowsItCannotRepresent(t *testing.T) {
	t.Parallel()
	cases := map[string]func(*eb.Transaction){
		"unknown direction": func(source *eb.Transaction) { source.CreditDebitIndicator = "OTHR" },
		"missing direction": func(source *eb.Transaction) { source.CreditDebitIndicator = "" },
		"bad currency":      func(source *eb.Transaction) { source.Amount.Currency = "euro" },
		"over-cap counterparty": func(source *eb.Transaction) {
			source.Creditor.Name = strings.Repeat("x", 501)
		},
		"too many remittance lines": func(source *eb.Transaction) {
			lines := make([]string, 21)
			for index := range lines {
				lines[index] = "line"
			}
			source.RemittanceInformation = lines
		},
	}
	for name, mutate := range cases {
		source := sourceTransaction()
		mutate(&source)
		if _, err := normalize(testAccountKey, testBankName, source); !errors.Is(err, errUnusable) {
			t.Fatalf("%s error = %v, want errUnusable", name, err)
		}
	}
}

func TestNormalizeProducesNFCText(t *testing.T) {
	t.Parallel()
	source := sourceTransaction()
	source.RemittanceInformation = []string{"Café"}
	source.Creditor.Name = "Café Ltd"
	content, err := normalize(testAccountKey, testBankName, source)
	if err != nil {
		t.Fatal(err)
	}
	if content.RemittanceInformation[0] != "Café" {
		t.Fatalf("remittance = %q", content.RemittanceInformation[0])
	}
	if content.CounterpartyName == nil || *content.CounterpartyName != "Café Ltd" {
		t.Fatalf("counterparty = %v", content.CounterpartyName)
	}
	// Normalizing at ingestion is what makes the digest reproducible on the phone.
	if _, err := content.Digest(); err != nil {
		t.Fatalf("digest over normalized content: %v", err)
	}
}

func TestNormalizeDropsEmptyOptionalText(t *testing.T) {
	t.Parallel()
	source := sourceTransaction()
	source.EntryReference = "   "
	source.Creditor = eb.TransactionParty{}
	source.RemittanceInformation = []string{" ", ""}
	content, err := normalize(testAccountKey, testBankName, source)
	if err != nil {
		t.Fatal(err)
	}
	if content.EntryReference != nil || content.CounterpartyName != nil {
		t.Fatalf("blank optional text became a value: %+v", content)
	}
	if content.RemittanceInformation != nil {
		t.Fatalf("remittance = %q, want nil", content.RemittanceInformation)
	}
}

// Live OP sandbox data embeds line breaks in remittance text. The row must normalize, keep the
// break, and produce a stable digest — this is the shape that used to fail the whole fetch.
func TestNormalizeKeepsEmbeddedLineBreaks(t *testing.T) {
	t.Parallel()
	source := sourceTransaction()
	source.RemittanceInformation = []string{
		"00000000026789907220",
		"TILIASIOINNIN PALVELUMAKSUT        \nAJALTA 1.7-31.7.2026",
	}
	source.Creditor.Name = "OSUUSPANKKI"
	content, err := normalize(testAccountKey, testBankName, source)
	if err != nil {
		t.Fatalf("a banked row with a line break must normalize: %v", err)
	}
	if len(content.RemittanceInformation) != 2 {
		t.Fatalf("remittance = %q", content.RemittanceInformation)
	}
	if !strings.Contains(content.RemittanceInformation[1], "\n") {
		t.Fatal("the line break must survive into the exported content")
	}
	if err := content.Validate(); err != nil {
		t.Fatalf("exported content rejected: %v", err)
	}
	digest, err := content.Digest()
	if err != nil || len(digest) != 64 {
		t.Fatalf("digest = %q, %v", digest, err)
	}
}

// A bank that names itself as the creditor of a card purchase is dropped and the merchant is read
// from the remittance; both providers share the rule.
func TestSelfNamedBankCounterpartyRule(t *testing.T) {
	t.Parallel()
	const bank = "Example Savings Bank"
	cases := []struct {
		name       string
		counter    string
		remittance string
		want       string // empty means no counterparty
	}{
		{"keyword and date", "Example Savings Bank", "PURCHASE 19/09/26 CORNER SHOP 12 TOWN", "CORNER SHOP 12 TOWN"},
		{"non-English prefix", "Example Savings Bank", "KARTENZAHLUNG 19.09.2026 Bäckerei  Beispiel", "Bäckerei Beispiel"},
		{"no prefix", "Example Savings Bank", "19-09-26 MARKET HALL CITY", "MARKET HALL CITY"},
		{"no date", "Example Savings Bank", "PURCHASE CORNER SHOP 12 TOWN", ""},
		{"invalid date", "Example Savings Bank", "PURCHASE 45/13/26 SHOP", ""},
		{"merchant without a letter", "Example Savings Bank", "PURCHASE 19/09/26 12345", ""},
		{"merchant too long", "Example Savings Bank", "PURCHASE 19/09/26 " + strings.Repeat("A", 141), ""},
		{"case and spacing variant", "  example   SAVINGS bank. ", "PURCHASE 19/09/26 SHOP", "SHOP"},
		{"real counterparty untouched", "Grocery Store", "PURCHASE 19/09/26 SHOP", "Grocery Store"},
	}
	for _, test := range cases {
		check := func(provider string, got *string) {
			switch {
			case test.want == "" && got != nil:
				t.Errorf("%s %s: counterparty = %q, want none", provider, test.name, *got)
			case test.want != "" && (got == nil || *got != test.want):
				t.Errorf("%s %s: counterparty = %v, want %q", provider, test.name, got, test.want)
			}
		}
		source := sourceTransaction()
		source.Creditor.Name = test.counter
		source.RemittanceInformation = []string{test.remittance}
		content, err := normalize(testAccountKey, bank, source)
		if err != nil {
			t.Fatal(err)
		}
		check("enable banking", content.CounterpartyName)
		if len(content.RemittanceInformation) != 1 || content.RemittanceInformation[0] != test.remittance {
			t.Errorf("%s: remittance changed: %v", test.name, content.RemittanceInformation)
		}

		var goCardless gocardless.Transaction
		raw, _ := json.Marshal(map[string]any{
			"bookingDate":                       "2026-09-20",
			"transactionAmount":                 map[string]string{"amount": "-8.40", "currency": "EUR"},
			"creditorName":                      test.counter,
			"remittanceInformationUnstructured": test.remittance,
		})
		if err := json.Unmarshal(raw, &goCardless); err != nil {
			t.Fatal(err)
		}
		content, err = normalizeGoCardless(testAccountKey, bank, goCardless)
		if err != nil {
			t.Fatal(err)
		}
		check("gocardless", content.CounterpartyName)
	}
}
