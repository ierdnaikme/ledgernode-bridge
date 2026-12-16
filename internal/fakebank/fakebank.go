//go:build fakebank

// Package fakebank is a deterministic bank for tests: a transaction source in both provider
// shapes (Enable Banking and GoCardless), chosen by scenario, and a fixture that creates the
// connection and account the source answers for.
//
// It compiles only with the build tag fakebank. A release build has no fake bank, so nothing in
// it can make Bridge store rows no bank sent.
//
// Every value is synthetic: names, references and account identifiers start with FAKE.
package fakebank

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gocardless"
)

// Scenario names one behaviour of the fake bank.
type Scenario string

const (
	// Small answers a handful of booked rows.
	Small Scenario = "small"
	// History25k answers 25,000 booked rows, enough for three batches of at most 10,000 rows.
	History25k Scenario = "history-25k"
	// UnreferencedEqual answers a 25,000-row history with four equal rows that carry no
	// reference, at response positions 500, 5,000, 12,000 and 22,000, so they fall into three
	// batches.
	UnreferencedEqual Scenario = "unreferenced-equal"
	// EmptyAccountName answers the small rows for an account the bank gave no name.
	EmptyAccountName Scenario = "empty-account-name"
	// ProvisionalReplaced answers a provisional row on the first call and its final version on
	// every later one. In the Enable Banking shape the provisional row is booked without a
	// reference, and the final row has one and the same purchase date, so the fetch links them.
	// GoCardless gives no purchase date, so in its shape the provisional row is pending and the
	// final row is booked.
	ProvisionalReplaced Scenario = "provisional-replaced"
	// ConsentExpired fails every call as an expired authorization.
	ConsentExpired Scenario = "consent-expired"
	// RateLimited fails every call as rate limited.
	RateLimited Scenario = "rate-limited"
	// Unavailable fails every call as a bank that could not be reached.
	Unavailable Scenario = "unavailable"
)

// Scenarios lists every scenario, sorted.
func Scenarios() []Scenario {
	all := []Scenario{Small, History25k, UnreferencedEqual, EmptyAccountName, ProvisionalReplaced,
		ConsentExpired, RateLimited, Unavailable}
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	return all
}

// Provider names, as bank_connections.provider stores them.
const (
	EnableBanking = "enable_banking"
	GoCardless    = "gocardless"
)

// AccountUID is the provider's identifier of the one fake account.
const AccountUID = "FAKE-ACCOUNT-1"

const (
	historyRows = 25_000
	smallRows   = 5
	// spanDays spreads booking dates over the days before the anchor, inside the default
	// initial history of 90 days.
	spanDays = 60
)

// equalPositions are the response positions of UnreferencedEqual's four equal rows.
var equalPositions = map[int]bool{500: true, 5_000: true, 12_000: true, 22_000: true}

// Bank answers for one scenario. Its rows are dated back from anchor, so the same scenario and
// anchor give the same rows on every run.
type Bank struct {
	scenario Scenario
	anchor   time.Time

	mu    sync.Mutex
	calls map[string]int
}

// New returns a bank for a scenario. anchor is the latest booking date it uses.
func New(scenario Scenario, anchor time.Time) (*Bank, error) {
	known := false
	for _, s := range Scenarios() {
		known = known || s == scenario
	}
	if !known {
		return nil, fmt.Errorf("fakebank: unknown scenario %q", scenario)
	}
	return &Bank{scenario: scenario, anchor: anchor.UTC().Truncate(24 * time.Hour), calls: map[string]int{}}, nil
}

// Scenario is the bank's scenario.
func (b *Bank) Scenario() Scenario { return b.scenario }

// Calls is how many times the bank was asked for an account's rows, in either shape.
func (b *Bank) Calls(accountUID string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.calls[accountUID]
}

// failure is the error a failing scenario answers with.
func (b *Bank) failure() error {
	switch b.scenario {
	case ConsentExpired:
		return banking.ErrConsentExpired
	case RateLimited:
		return banking.ErrRateLimited
	case Unavailable:
		return banking.ErrBankUnavailable
	}
	return nil
}

// call counts one request and returns which call it was, from 1.
func (b *Bank) call(accountUID string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls[accountUID]++
	return b.calls[accountUID]
}

// row is one synthetic transaction, in neither provider's shape yet.
type row struct {
	reference   string // "" for none
	bookingDate string
	purchase    string // the purchase date, "" for none
	amount      string // unsigned
	debit       bool
	pending     bool
	counterpart string
	remittance  string
}

func (b *Bank) day(back int) string {
	return b.anchor.AddDate(0, 0, -back).Format(time.DateOnly)
}

func (b *Bank) generated(index int) row {
	return row{
		reference:   fmt.Sprintf("FAKE-REF-%06d", index),
		bookingDate: b.day(index % spanDays),
		amount:      fmt.Sprintf("%d.%02d", index%900+1, index%100),
		debit:       index%7 != 0,
		counterpart: fmt.Sprintf("FAKE counterparty %03d", index%1000),
		remittance:  fmt.Sprintf("FAKE remittance %d", index),
	}
}

// equalRow is UnreferencedEqual's repeated row: no reference, and the same account, direction,
// booking date, currency, amount and text every time.
func (b *Bank) equalRow() row {
	return row{bookingDate: b.day(3), amount: "10.50", debit: true, counterpart: "FAKE equal shop",
		remittance: "FAKE equal purchase"}
}

// rows answers the scenario's rows for one call, before the date window is applied.
func (b *Bank) rows(accountUID string, call int) []row {
	if accountUID != AccountUID {
		return nil
	}
	switch b.scenario {
	case Small, EmptyAccountName:
		out := make([]row, smallRows)
		for i := range out {
			out[i] = b.generated(i)
		}
		return out
	case History25k:
		out := make([]row, historyRows)
		for i := range out {
			out[i] = b.generated(i)
		}
		return out
	case UnreferencedEqual:
		out := make([]row, historyRows)
		for i := range out {
			if equalPositions[i] {
				out[i] = b.equalRow()
				continue
			}
			out[i] = b.generated(i)
		}
		return out
	case ProvisionalReplaced:
		other := b.generated(1)
		if call == 1 {
			return []row{{bookingDate: b.day(4), purchase: b.day(6), amount: "23.50", debit: true,
				pending: true, remittance: "FAKE CARD OPERATION"}, other}
		}
		return []row{{reference: "FAKE-REF-FINAL", bookingDate: b.day(2), purchase: b.day(6), amount: "23.50",
			debit: true, counterpart: "FAKE shop", remittance: "FAKE CARD PURCHASE"}, other}
	}
	return nil
}

// window keeps the rows booked inside the inclusive window.
func window(rows []row, from, to string) []row {
	out := rows[:0:0]
	for _, r := range rows {
		if (from == "" || r.bookingDate >= from) && (to == "" || r.bookingDate <= to) {
			out = append(out, r)
		}
	}
	return out
}

// EnableBankingSource answers in Enable Banking's shape.
type EnableBankingSource struct{ bank *Bank }

// EnableBanking returns the bank's Enable Banking shape.
func (b *Bank) EnableBanking() *EnableBankingSource { return &EnableBankingSource{bank: b} }

// Transactions answers one account's rows for the inclusive window.
func (s *EnableBankingSource) Transactions(ctx context.Context, accountUID, dateFrom, dateTo string) ([]eb.Transaction, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	call := s.bank.call(accountUID)
	if err := s.bank.failure(); err != nil {
		return nil, err
	}
	rows := window(s.bank.rows(accountUID, call), dateFrom, dateTo)
	out := make([]eb.Transaction, 0, len(rows))
	for _, r := range rows {
		t := eb.Transaction{
			EntryReference:        r.reference,
			Amount:                eb.TransactionAmount{Amount: r.amount, Currency: "EUR"},
			CreditDebitIndicator:  "DBIT",
			Status:                "BOOK",
			BookingDate:           r.bookingDate,
			ValueDate:             r.bookingDate,
			TransactionDate:       r.purchase,
			RemittanceInformation: []string{r.remittance},
		}
		if !r.debit {
			t.CreditDebitIndicator = "CRDT"
		}
		// The Enable Banking provisional row is booked without a reference; pending stays a
		// GoCardless notion here.
		party := eb.TransactionParty{Name: r.counterpart}
		if r.debit {
			t.Creditor = party
		} else {
			t.Debtor = party
		}
		out = append(out, t)
	}
	return out, nil
}

// GoCardlessSource answers in GoCardless's shape.
type GoCardlessSource struct{ bank *Bank }

// GoCardless returns the bank's GoCardless shape.
func (b *Bank) GoCardless() *GoCardlessSource { return &GoCardlessSource{bank: b} }

type gcRow struct {
	TransactionID                     string            `json:"transactionId,omitempty"`
	EntryReference                    string            `json:"entryReference,omitempty"`
	BookingDate                       string            `json:"bookingDate"`
	ValueDate                         string            `json:"valueDate,omitempty"`
	TransactionAmount                 map[string]string `json:"transactionAmount"`
	CreditorName                      string            `json:"creditorName,omitempty"`
	DebtorName                        string            `json:"debtorName,omitempty"`
	RemittanceInformationUnstructured string            `json:"remittanceInformationUnstructured,omitempty"`
}

// Transactions answers one account's rows for the inclusive window.
func (s *GoCardlessSource) Transactions(ctx context.Context, accountID, dateFrom, dateTo string) (gocardless.Transactions, error) {
	if err := ctx.Err(); err != nil {
		return gocardless.Transactions{}, err
	}
	call := s.bank.call(accountID)
	if err := s.bank.failure(); err != nil {
		return gocardless.Transactions{}, err
	}
	booked, pending := []gcRow{}, []gcRow{}
	for _, r := range window(s.bank.rows(accountID, call), dateFrom, dateTo) {
		amount := r.amount
		if r.debit {
			amount = "-" + amount
		}
		g := gcRow{
			TransactionID:                     strings.Replace(r.reference, "FAKE-REF", "FAKE-TX", 1),
			EntryReference:                    r.reference,
			BookingDate:                       r.bookingDate,
			ValueDate:                         r.bookingDate,
			TransactionAmount:                 map[string]string{"amount": amount, "currency": "EUR"},
			RemittanceInformationUnstructured: r.remittance,
		}
		if r.debit {
			g.CreditorName = r.counterpart
		} else {
			g.DebtorName = r.counterpart
		}
		if r.pending {
			pending = append(pending, g)
			continue
		}
		booked = append(booked, g)
	}
	// The provider's types keep their lists unexported, so the answer goes through the same JSON
	// decoding a real response does.
	body, err := json.Marshal(map[string]any{"transactions": map[string]any{"booked": booked, "pending": pending}})
	if err != nil {
		return gocardless.Transactions{}, err
	}
	var out gocardless.Transactions
	if err := json.Unmarshal(body, &out); err != nil {
		return gocardless.Transactions{}, err
	}
	return out, nil
}
