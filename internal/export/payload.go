package export

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Payload builds one batch's decrypted payload: the rows in the order given, and the accounts they
// reference in the order of first use. With balances off it is payload version 1 and carries no
// supersedes_digest; with them on, version 2.
func Payload(exportID wire.UUID, createdAt time.Time, accounts map[string]envelope.ExportAccount, rows []Row,
	includeBalances bool) ([]byte, error) {
	payload, err := envelope.NewExportPayload([16]byte(exportID), uint64(createdAt.Unix())) //nolint:gosec // the clock of a running Bridge, never before 1970.
	if err != nil {
		return nil, err
	}
	if includeBalances {
		payload.SchemaVersion = envelope.PayloadVersion2
	}
	seen := map[string]bool{}
	payload.Transactions = make([]envelope.ExportTransaction, 0, len(rows))
	for _, row := range rows {
		t := row.Transaction
		if !includeBalances {
			t.SupersedesDigest = ""
		}
		payload.Transactions = append(payload.Transactions, t)
		key := t.Content.SourceAccountKey
		if seen[key] {
			continue
		}
		seen[key] = true
		account, ok := accounts[key]
		if !ok {
			return nil, fmt.Errorf("export: a row references an account that is not stored")
		}
		if !includeBalances {
			account.Balance = nil
		}
		payload.Accounts = append(payload.Accounts, account)
	}
	return payload.Marshal()
}

// Sizer predicts a payload's exact length without building it: the JSON of a payload is a fixed
// frame plus each array element and the commas between them, so the sum of the elements' own
// encodings is exact. Payload still builds and checks the real bytes.
type Sizer struct {
	accounts        map[string]envelope.ExportAccount
	includeBalances bool
	empty           int
	accountSize     map[string]int
}

// NewSizer measures the empty frame once.
func NewSizer(accounts map[string]envelope.ExportAccount, includeBalances bool) (*Sizer, error) {
	frame, err := Payload(wire.UUID{1}, time.Unix(0, 0), accounts, nil, includeBalances)
	if err != nil {
		return nil, err
	}
	return &Sizer{accounts: accounts, includeBalances: includeBalances, empty: len(frame),
		accountSize: map[string]int{}}, nil
}

// Empty is the length of a payload without rows.
func (s *Sizer) Empty() int { return s.empty }

// Row is what the row adds to a payload that already holds rows: its encoding and a comma.
func (s *Sizer) Row(row Row) (int, error) {
	t := row.Transaction
	if !s.includeBalances {
		t.SupersedesDigest = ""
	}
	encoded, err := json.Marshal(t)
	if err != nil {
		return 0, err
	}
	return len(encoded) + 1, nil
}

// Account is what the account adds to a payload that already lists accounts: its encoding and a
// comma.
func (s *Sizer) Account(key string) (int, error) {
	if n, ok := s.accountSize[key]; ok {
		return n, nil
	}
	account, ok := s.accounts[key]
	if !ok {
		return 0, fmt.Errorf("export: a row references an account that is not stored")
	}
	if !s.includeBalances {
		account.Balance = nil
	}
	encoded, err := json.Marshal(account)
	if err != nil {
		return 0, err
	}
	s.accountSize[key] = len(encoded) + 1
	return len(encoded) + 1, nil
}

// Size is the length of a payload whose rows and accounts add the sums given: each array's first
// element has no comma before it.
func (s *Sizer) Size(rowBytes, rows, accountBytes, accounts int) int {
	n := s.empty + rowBytes + accountBytes
	if rows > 0 {
		n--
	}
	if accounts > 0 {
		n--
	}
	return n
}
