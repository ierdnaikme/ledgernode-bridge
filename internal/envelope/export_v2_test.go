package envelope

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type exportV2Vectors struct {
	Valid []struct {
		Name            string   `json:"name"`
		PayloadJSON     string   `json:"payload_json"`
		SchemaVersion   uint16   `json:"schema_version"`
		TransactionRows int      `json:"transaction_count"`
		Supersedes      []string `json:"supersedes_digests"`
		Balances        []struct {
			SourceAccountKey string `json:"source_account_key"`
			Amount           string `json:"amount"`
			CreditDebit      string `json:"credit_debit"`
			Currency         string `json:"currency"`
			ReferenceDate    string `json:"reference_date"`
		} `json:"balances"`
	} `json:"valid"`
	Rejections []struct {
		Name        string `json:"name"`
		PayloadJSON string `json:"payload_json"`
	} `json:"rejections"`
}

func loadExportV2Vectors(t testing.TB) exportV2Vectors {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("..", "..", "spec", "vectors", "inherited", "export-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors exportV2Vectors
	if err := json.Unmarshal(content, &vectors); err != nil {
		t.Fatal(err)
	}

	return vectors
}

// TestExportV2GoldenVectorsDecodeAndReencodeByteForByte is the golden gate for payload v2: every
// valid payload decodes to the published balances and re-encodes to the same bytes, and every
// rejection is refused.
func TestExportV2GoldenVectorsDecodeAndReencodeByteForByte(t *testing.T) {
	vectors := loadExportV2Vectors(t)
	if len(vectors.Valid) != 4 || len(vectors.Rejections) < 18 {
		t.Fatalf("vector file is incomplete: %d valid, %d rejections", len(vectors.Valid), len(vectors.Rejections))
	}
	for _, vector := range vectors.Valid {
		t.Run(vector.Name, func(t *testing.T) {
			payload, err := ParseExportPayload([]byte(vector.PayloadJSON))
			if err != nil {
				t.Fatalf("valid payload rejected: %v", err)
			}
			if payload.SchemaVersion != vector.SchemaVersion || len(payload.Transactions) != vector.TransactionRows {
				t.Fatalf("decoded header mismatch: %d, %d rows", payload.SchemaVersion, len(payload.Transactions))
			}
			var supersedes []string
			for _, transaction := range payload.Transactions {
				if transaction.SupersedesDigest != "" {
					supersedes = append(supersedes, transaction.SupersedesDigest)
				}
			}
			if strings.Join(supersedes, ",") != strings.Join(vector.Supersedes, ",") {
				t.Fatalf("decoded supersedes digests %v, want %v", supersedes, vector.Supersedes)
			}
			var got int
			for _, account := range payload.Accounts {
				if account.Balance == nil {
					continue
				}
				want := vector.Balances[got]
				got++
				if account.SourceAccountKey != want.SourceAccountKey || account.Balance.Amount != want.Amount ||
					account.Balance.CreditDebit != want.CreditDebit || account.Balance.Currency != want.Currency ||
					account.Balance.ReferenceDate != want.ReferenceDate || account.Balance.Kind != BalanceKindBooked {
					t.Fatalf("balance %d differs: %+v", got, account.Balance)
				}
			}
			if got != len(vector.Balances) {
				t.Fatalf("decoded %d balances, want %d", got, len(vector.Balances))
			}
			encoded, err := payload.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if string(encoded) != vector.PayloadJSON {
				t.Fatalf("re-encoded bytes differ:\n%s\n%s", encoded, vector.PayloadJSON)
			}
		})
	}
	for _, vector := range vectors.Rejections {
		t.Run("reject_"+vector.Name, func(t *testing.T) {
			if _, err := ParseExportPayload([]byte(vector.PayloadJSON)); err == nil {
				t.Fatal("malformed v2 payload was accepted")
			}
		})
	}
}

func TestExportV1PayloadWithABalanceCannotBeMarshaled(t *testing.T) {
	payload, err := NewExportPayload([16]byte{1}, 1_775_808_000)
	if err != nil {
		t.Fatal(err)
	}
	payload.Accounts = []ExportAccount{{
		SourceAccountKey: "3f0a1e5c-9d64-4c1b-8a77-2f5c9b0c6d21", Name: "A", Currency: "EUR",
		Balance: &ExportBalance{Amount: "1.00", CreditDebit: "credit", Currency: "EUR", ReferenceDate: "2026-04-09", Kind: BalanceKindBooked},
	}}
	if _, err := payload.Marshal(); err == nil {
		t.Fatal("a v1 payload carried a balance")
	}
	payload.SchemaVersion = PayloadVersion2
	if _, err := payload.Marshal(); err != nil {
		t.Fatalf("v2 with a balance should marshal: %v", err)
	}
}

func TestExportBalanceRequiresARealCalendarDate(t *testing.T) {
	balance := ExportBalance{
		Amount: "1.00", CreditDebit: "credit", Currency: "EUR", ReferenceDate: "2026-02-31", Kind: BalanceKindBooked,
	}
	if err := balance.validate(); err == nil {
		t.Fatal("2026-02-31 was accepted")
	}
	balance.ReferenceDate = "2026-02-28"
	if err := balance.validate(); err != nil {
		t.Fatalf("a real date was refused: %v", err)
	}
	balance.ReferenceDate = "2024-02-29"
	if err := balance.validate(); err != nil {
		t.Fatalf("a leap day was refused: %v", err)
	}
}
