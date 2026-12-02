package envelope

import (
	"strings"
	"testing"
)

const (
	supersedesTestAccount = "3f0a1e5c-9d64-4c1b-8a77-2f5c9b0c6d21"
	supersedesTestPrior   = "abababababababababababababababababababababababababababababababab"
)

func supersedesTestPayload(t testing.TB, version uint16, supersedes string) ExportPayload {
	t.Helper()
	payload, err := NewExportPayload([16]byte{1}, 1_775_808_000)
	if err != nil {
		t.Fatal(err)
	}
	payload.SchemaVersion = version
	payload.Accounts = []ExportAccount{{SourceAccountKey: supersedesTestAccount, Name: "A", Currency: "EUR"}}
	reference := "BGL-1"
	transaction, err := NewExportTransaction(TransactionContent{
		SourceAccountKey: supersedesTestAccount, EntryReference: &reference, BookingDate: "2026-08-06",
		Amount: "23.50", Currency: "EUR", CreditDebit: "debit", Status: "booked",
		RemittanceInformation: []string{"PURCHASE"},
	})
	if err != nil {
		t.Fatal(err)
	}
	transaction.SupersedesDigest = supersedes
	payload.Transactions = []ExportTransaction{transaction}

	return payload
}

func TestSupersedesDigestIsAcceptedInV2AndRoundTrips(t *testing.T) {
	t.Parallel()
	payload := supersedesTestPayload(t, PayloadVersion2, supersedesTestPrior)
	encoded, err := payload.Marshal()
	if err != nil {
		t.Fatalf("a valid v2 payload was refused: %v", err)
	}
	// The field follows the row's own digest and is a plain string.
	if !strings.Contains(string(encoded), `"source_content_digest":"`+payload.Transactions[0].Digest+
		`","supersedes_digest":"`+supersedesTestPrior+`"}`) {
		t.Fatalf("unexpected encoding: %s", encoded)
	}
	decoded, err := ParseExportPayload(encoded)
	if err != nil {
		t.Fatalf("round trip refused: %v", err)
	}
	if decoded.Transactions[0].SupersedesDigest != supersedesTestPrior {
		t.Fatalf("supersedes_digest = %q", decoded.Transactions[0].SupersedesDigest)
	}
	again, err := decoded.Marshal()
	if err != nil || string(again) != string(encoded) {
		t.Fatalf("re-encoding differs: %v", err)
	}
}

func TestPayloadWithoutASupersedesDigestEncodesWithoutTheField(t *testing.T) {
	t.Parallel()
	for _, version := range []uint16{PayloadVersion1, PayloadVersion2} {
		encoded, err := supersedesTestPayload(t, version, "").Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), "supersedes_digest") {
			t.Fatalf("v%d carries the field without a value: %s", version, encoded)
		}
	}
}

func TestSupersedesDigestRulesAreEnforced(t *testing.T) {
	t.Parallel()
	own := supersedesTestPayload(t, PayloadVersion2, "").Transactions[0].Digest
	cases := []struct {
		name    string
		version uint16
		value   string
	}{
		{"forbidden in v1", PayloadVersion1, supersedesTestPrior},
		{"uppercase hex", PayloadVersion2, strings.ToUpper(supersedesTestPrior)},
		{"too short", PayloadVersion2, supersedesTestPrior[:63]},
		{"too long", PayloadVersion2, supersedesTestPrior + "00"},
		{"not hex", PayloadVersion2, strings.Repeat("g", 64)},
		{"own digest", PayloadVersion2, own},
	}
	for _, c := range cases {
		if _, err := supersedesTestPayload(t, c.version, c.value).Marshal(); err == nil {
			t.Errorf("%s: marshal accepted it", c.name)
		}
	}
}

func TestSupersedesDigestParsingIsStrict(t *testing.T) {
	t.Parallel()
	valid, err := supersedesTestPayload(t, PayloadVersion2, supersedesTestPrior).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	field := `"supersedes_digest":"` + supersedesTestPrior + `"`
	if !strings.Contains(string(valid), field) {
		t.Fatalf("fixture lacks the field: %s", valid)
	}
	mutations := map[string]string{
		"null":      `"supersedes_digest":null`,
		"empty":     `"supersedes_digest":""`,
		"number":    `"supersedes_digest":12`,
		"uppercase": `"supersedes_digest":"` + strings.ToUpper(supersedesTestPrior) + `"`,
		"duplicate": field + `,` + field,
	}
	for name, replacement := range mutations {
		mutated := strings.Replace(string(valid), field, replacement, 1)
		if _, err := ParseExportPayload([]byte(mutated)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// A v1 payload carrying the field is refused on parse as well.
	v1 := strings.Replace(string(valid), `"schema_version":2`, `"schema_version":1`, 1)
	if _, err := ParseExportPayload([]byte(v1)); err == nil {
		t.Error("a v1 payload with supersedes_digest was accepted")
	}
}
