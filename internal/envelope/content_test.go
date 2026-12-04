package envelope

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/text/unicode/norm"
)

type publishedContentSet struct {
	Format     string                   `json:"format"`
	Domain     string                   `json:"domain"`
	Base       publishedContentVector   `json:"base"`
	Mutations  []publishedContentVector `json:"mutations"`
	Rejections []publishedContentReject `json:"rejections"`
}

type publishedContentVector struct {
	Name         string             `json:"name"`
	Transaction  TransactionContent `json:"transaction"`
	CanonicalHex string             `json:"canonical_hex"`
	Digest       string             `json:"source_content_digest"`
}

type publishedContentReject struct {
	Name        string             `json:"name"`
	Transaction TransactionContent `json:"transaction"`
	Reason      string             `json:"reason"`
}

func TestPublishedSourceContentVectors(t *testing.T) {
	t.Parallel()
	vectors := loadContentVectors(t)
	if vectors.Domain != SourceContentDomain {
		t.Fatalf("published domain = %q, want %q", vectors.Domain, SourceContentDomain)
	}
	all := append([]publishedContentVector{vectors.Base}, vectors.Mutations...)
	digests := make(map[string]string, len(all))
	for _, vector := range all {
		canonical, err := vector.Transaction.Canonical()
		if err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		if hex.EncodeToString(canonical) != vector.CanonicalHex {
			t.Fatalf("%s canonical = %s, want %s", vector.Name, hex.EncodeToString(canonical), vector.CanonicalHex)
		}
		if !strings.HasPrefix(string(canonical), SourceContentDomain) {
			t.Fatalf("%s canonical encoding is not domain separated", vector.Name)
		}
		digest, err := vector.Transaction.Digest()
		if err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		if digest != vector.Digest {
			t.Fatalf("%s digest = %s, want %s", vector.Name, digest, vector.Digest)
		}
		// Every published mutation touches exactly one signed field, so a collision means a field
		// is not bound into the digest at all.
		if previous, duplicate := digests[digest]; duplicate {
			t.Fatalf("%s collides with %s", vector.Name, previous)
		}
		digests[digest] = vector.Name
	}
	if len(vectors.Mutations) < 15 {
		t.Fatalf("published mutations = %d, want every signed field covered", len(vectors.Mutations))
	}
}

func TestPublishedSourceContentRejections(t *testing.T) {
	t.Parallel()
	vectors := loadContentVectors(t)
	if len(vectors.Rejections) == 0 {
		t.Fatal("no published rejection cases")
	}
	for _, rejection := range vectors.Rejections {
		if err := rejection.Transaction.Validate(); err == nil {
			t.Fatalf("%s was accepted: %s", rejection.Name, rejection.Reason)
		}
		if _, err := rejection.Transaction.Digest(); err == nil {
			t.Fatalf("%s produced a digest: %s", rejection.Name, rejection.Reason)
		}
	}
}

func TestSourceContentSeparatesAbsentFromEmpty(t *testing.T) {
	t.Parallel()
	empty := ""
	absent := validContent()
	absent.EntryReference = nil
	present := validContent()
	present.EntryReference = &empty

	absentDigest, err := absent.Digest()
	if err != nil {
		t.Fatal(err)
	}
	presentDigest, err := present.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if absentDigest == presentDigest {
		t.Fatal("an absent field must not hash like an empty one")
	}
}

func TestSourceContentRequiresNormalizedText(t *testing.T) {
	t.Parallel()
	decomposed := validContent()
	// An explicit combining acute accent keeps this string decomposed no matter what an editor
	// does to the file. Producers normalize once, at ingestion.
	decomposed.RemittanceInformation = []string{"Cafe\u0301"}
	if err := decomposed.Validate(); err == nil {
		t.Fatal("non-NFC text must reject")
	}
	if CodeOf(func() error { _, err := decomposed.Digest(); return err }()) != CodePayloadBinding {
		t.Fatal("non-NFC text must reject with the payload binding code")
	}
}

func TestTransactionContentEncodesRequiredArray(t *testing.T) {
	t.Parallel()
	content := validContent()
	content.RemittanceInformation = nil
	encoded, err := json.Marshal(content)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"remittance_information":[]`) {
		t.Fatalf("encoded = %s", encoded)
	}
	if !strings.Contains(string(encoded), `"source_account_key"`) {
		t.Fatalf("encoded = %s", encoded)
	}
}

func TestTransactionContentCaps(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", MaxDisplayTextLength+1)
	overCap := validContent()
	overCap.CounterpartyName = &long
	if err := overCap.Validate(); err == nil {
		t.Fatal("an over-cap counterparty name must reject rather than truncate")
	}
	line := strings.Repeat("y", MaxRemittanceLineLength+1)
	overLine := validContent()
	overLine.RemittanceInformation = []string{line}
	if err := overLine.Validate(); err == nil {
		t.Fatal("an over-cap remittance line must reject rather than truncate")
	}
	amounts := map[string]bool{
		"0":                                    true,
		"0.00":                                 true,
		"1234.56":                              true,
		"1234":                                 true,
		"":                                     false,
		".5":                                   false,
		"5.":                                   false,
		"1,5":                                  false,
		"-1":                                   false,
		"1.2.3":                                false,
		"1e3":                                  false,
		strings.Repeat("9", MaxAmountLength+1): false,
	}
	for amount, valid := range amounts {
		content := validContent()
		content.Amount = amount
		if err := content.Validate(); (err == nil) != valid {
			t.Fatalf("amount %q accepted = %v, want %v", amount, err == nil, valid)
		}
	}
}

func TestTextCapsCountUnicodeCodePoints(t *testing.T) {
	t.Parallel()
	withinCap := validContent()
	name := strings.Repeat("é", MaxDisplayTextLength)
	withinCap.CounterpartyName = &name
	if err := withinCap.Validate(); err != nil {
		t.Fatalf("%d multibyte characters were rejected: %v", MaxDisplayTextLength, err)
	}
	overCap := name + "é"
	withinCap.CounterpartyName = &overCap
	if err := withinCap.Validate(); err == nil {
		t.Fatalf("%d characters were accepted", MaxDisplayTextLength+1)
	}
}

func TestExportSchemaRejectsUnknownDuplicateMissingAndNullFields(t *testing.T) {
	t.Parallel()
	content := validContent()
	digest, err := content.Digest()
	if err != nil {
		t.Fatal(err)
	}
	transaction, err := json.Marshal(ExportTransaction{Content: content, Digest: digest})
	if err != nil {
		t.Fatal(err)
	}
	valid := `{"schema_version":1,` +
		`"export_id":"018f6b8c-7a2d-4a5e-9c11-223344556677",` +
		`"created_at":"2026-04-10T08:00:00Z",` +
		`"accounts":[{"source_account_key":"` + content.SourceAccountKey + `",` +
		`"name":"Everyday","currency":"EUR"}],` +
		`"transactions":[` + string(transaction) + `]}`
	if _, err := ParseExportPayload([]byte(valid)); err != nil {
		t.Fatalf("valid payload rejected: %v", err)
	}

	cases := map[string]string{
		"unknown top-level":    strings.Replace(valid, `"accounts":`, `"unknown":1,"accounts":`, 1),
		"duplicate top-level":  strings.Replace(valid, `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1),
		"missing top-level":    strings.Replace(valid, `"created_at":"2026-04-10T08:00:00Z",`, "", 1),
		"invalid timestamp":    strings.Replace(valid, "2026-04-10T08:00:00Z", "2026-04-10T99:00:00Z", 1),
		"unknown account":      strings.Replace(valid, `"name":"Everyday"`, `"name":"Everyday","unknown":1`, 1),
		"duplicate account":    strings.Replace(valid, `"name":"Everyday"`, `"name":"Everyday","name":"Other"`, 1),
		"missing account":      strings.Replace(valid, `"name":"Everyday",`, "", 1),
		"unknown transaction":  strings.Replace(valid, `"source_content_digest":`, `"unknown":1,"source_content_digest":`, 1),
		"duplicate nullable":   strings.Replace(valid, `"entry_reference":`, `"entry_reference":null,"entry_reference":`, 1),
		"missing nullable":     strings.Replace(valid, `"entry_reference":"REF-1",`, "", 1),
		"null accounts":        strings.Replace(valid, `"accounts":[{"source_account_key":"`+content.SourceAccountKey+`","name":"Everyday","currency":"EUR"}]`, `"accounts":null`, 1),
		"null transactions":    strings.Replace(valid, `"transactions":[`+string(transaction)+`]`, `"transactions":null`, 1),
		"null remittance":      strings.Replace(valid, `"remittance_information":["CARD PURCHASE"]`, `"remittance_information":null`, 1),
		"null remittance line": strings.Replace(valid, `"remittance_information":["CARD PURCHASE"]`, `"remittance_information":["CARD PURCHASE",null]`, 1),
		"null account":         strings.Replace(valid, `"accounts":[{`, `"accounts":[null,{`, 1),
		"empty account name":   strings.Replace(valid, `"name":"Everyday"`, `"name":""`, 1),
	}
	for name, malformed := range cases {
		if _, err := ParseExportPayload([]byte(malformed)); err == nil {
			t.Fatalf("%s payload was accepted: %s", name, malformed)
		}
	}
	for name, malformed := range map[string][]byte{
		"trailing JSON": []byte(valid + `{}`),
		"invalid UTF-8": append(append([]byte{}, valid...), 0xff),
	} {
		if _, err := ParseExportPayload(malformed); err == nil {
			t.Fatalf("%s payload was accepted", name)
		}
	}
}

func validContent() TransactionContent {
	reference := "REF-1"
	valueDate := "2026-08-02"
	counterparty := "Grocery Store"

	return TransactionContent{
		SourceAccountKey:      "3f0a1e5c-9d64-4c1b-8a77-2f5c9b0c6d21",
		EntryReference:        &reference,
		BookingDate:           "2026-08-01",
		ValueDate:             &valueDate,
		Amount:                "10.00",
		Currency:              "EUR",
		CreditDebit:           "debit",
		Status:                "booked",
		RemittanceInformation: []string{"CARD PURCHASE"},
		CounterpartyName:      &counterparty,
	}
}

func loadContentVectors(t testing.TB) publishedContentSet {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("..", "..", "spec", "vectors", "inherited", "source-content.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors publishedContentSet
	if err := json.Unmarshal(content, &vectors); err != nil {
		t.Fatal(err)
	}

	return vectors
}

// Every exported date must be a real day, as the phone's calendar round trip requires (review F-19).
func TestValidLocalDateRequiresARealDay(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]bool{
		"2026-08-06": true,
		"2024-02-29": true,
		"0001-01-01": true,
		"9999-12-31": true,
		"2026-02-29": false,
		"2026-02-30": false,
		"2026-04-31": false,
		"2026-13-01": false,
		"2026-01-00": false,
		"0000-01-01": false,
		"2026-1-01":  false,
		"2026/01/01": false,
		"２０２６-01-01": false,
		"":           false,
	} {
		if got := ValidLocalDate(value); got != want {
			t.Errorf("ValidLocalDate(%q) = %v, want %v", value, got, want)
		}
	}
	content := TransactionContent{
		SourceAccountKey: "11111111-2222-4333-8444-555555555555", BookingDate: "2026-02-30",
		Amount: "1.00", Currency: "EUR", CreditDebit: "debit", Status: "booked",
		RemittanceInformation: []string{},
	}
	if err := content.Validate(); err == nil {
		t.Fatal("content with an impossible booking date validated")
	}
	content.BookingDate = "2026-02-28"
	if err := content.Validate(); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	impossible := "2026-04-31"
	content.ValueDate = &impossible
	if err := content.Validate(); err == nil {
		t.Fatal("content with an impossible value date validated")
	}
}

// Text the phone would reject the whole export for is made safe: display text keeps its length
// with unknown scalars replaced, and an entry reference is refused rather than rewritten (review N-1).
func TestPhoneSafeTextFollowsThePhonesPolicy(t *testing.T) {
	t.Parallel()
	if policyAssigned == nil || textPolicyVersion != PhoneUnicodeVersion {
		t.Fatalf("text policy version %q (NFC tables %q) is not the phone's %q: a character the phone accepts would become U+FFFD",
			textPolicyVersion, norm.Version, PhoneUnicodeVersion)
	}
	for _, check := range []struct{ left, right, older string }{
		{"15.0.0", "17.0.0", "15.0.0"}, {"17.0.0", "15.1.0", "15.1.0"}, {"18.0.0", "17.0.0", "17.0.0"},
		{"17.0.0", "17.0.0", "17.0.0"},
	} {
		if got := olderVersion(check.left, check.right); got != check.older {
			t.Errorf("olderVersion(%s, %s) = %s", check.left, check.right, got)
		}
	}

	// U+0378 is unassigned in every version; U+1FAE9 was assigned in Unicode 16.
	if got := PhoneSafeText("CAFE \u0378 TOKYO"); got != "CAFE \uFFFD TOKYO" {
		t.Errorf("unassigned scalar = %q", got)
	}
	// Assigned in Unicode 16 and accepted by the phone, so it passes through unchanged.
	if got := PhoneSafeText("tired \U0001FAE9"); got != "tired \U0001FAE9" {
		t.Errorf("a Unicode 16 scalar = %q", got)
	}
	if got := PhoneSafeText("Café"); got != "Café" {
		t.Errorf("not NFC = %q", got)
	}
	// Scalars the phone removes from display text by itself are left to it.
	if got := PhoneSafeText("ZERO\u200BWIDTH"); got != "ZERO\u200BWIDTH" {
		t.Errorf("default-ignorable display scalar = %q", got)
	}

	for value, want := range map[string]bool{
		"INV-2026-001":  true,
		"Ref ÄÖ 42":     true,
		"INV\t42":       false,
		"INV\n42":       false,
		"INV\u200B42":   false,
		"INV\u00AD42":   false,
		"INV\u202E42":   false,
		"INV\u200D42":   false,
		"INV❤\uFE0F":    false,
		"INV\U000E0041": false,
		"INV\u0378":     false,
		"Café":         false,
	} {
		if got := PhoneSafeReference(value); got != want {
			t.Errorf("PhoneSafeReference(%q) = %v, want %v", value, got, want)
		}
	}
	for value, want := range map[string]bool{
		"Everyday": true, "\u200B\u00AD": false, "ㅤ": false, " ": false, "\u0378": false, "€": true,
	} {
		if got := PhoneVisible(value); got != want {
			t.Errorf("PhoneVisible(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestPhoneSafeContentLeavesTheCallersRowAlone(t *testing.T) {
	t.Parallel()
	reference := "INV\u200B42"
	counterparty := "Shop \u0378"
	lines := []string{"fine", "bad \u0378"}
	original := TransactionContent{
		SourceAccountKey: "11111111-2222-4333-8444-555555555555", EntryReference: &reference,
		BookingDate: "2026-08-06", Amount: "1.00", Currency: "EUR", CreditDebit: "debit",
		Status: "booked", RemittanceInformation: lines, CounterpartyName: &counterparty,
	}
	safe, changed := PhoneSafeContent(original)
	if !changed || safe.EntryReference != nil || *safe.CounterpartyName != "Shop \uFFFD" ||
		safe.RemittanceInformation[0] != "fine" || safe.RemittanceInformation[1] != "bad \uFFFD" {
		t.Fatalf("safe = %+v", safe)
	}
	if lines[1] != "bad \u0378" || *original.EntryReference != reference {
		t.Fatal("the caller's row was modified")
	}
	if err := safe.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, again := PhoneSafeContent(safe); again {
		t.Fatal("phone-safe content changed a second time")
	}
}
