package fetch

import (
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
)

// The source-content digest decides what the phone sees as "changed at source". These digests are
// pinned as literals so no refactor, and no later provider, can silently re-digest stored rows.
func TestNormalizeGoldenDigests(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(*eb.Transaction)
		want   string
	}{
		{"booked debit", func(*eb.Transaction) {}, "49e8b2222809efbcfe2c53cb30e17e5590186cd8ae1ddf389f4d28526343a114"},
		{"credit names debtor", func(s *eb.Transaction) { s.CreditDebitIndicator = "crdt" }, "67e390a77801c0b7a3fce4335aae707f243699f7b8067fdab656985c835055d8"},
		{"missing status", func(s *eb.Transaction) { s.Status = "" }, "49e8b2222809efbcfe2c53cb30e17e5590186cd8ae1ddf389f4d28526343a114"},
		{"value date fallback", func(s *eb.Transaction) { s.BookingDate = "" }, "8d1c895c3b443dd28cbd251e9e109ecefd69cba72cbeb8ad282b9b9029d28509"},
		{"transaction date fallback", func(s *eb.Transaction) {
			s.BookingDate, s.ValueDate, s.TransactionDate = "", "", "2026-08-03"
		}, "d8dcdf395a5e1794cf87279a467a9f0b3d7ba23e6c4bb845cb66000edfd626e3"},
		{"negative amount", func(s *eb.Transaction) { s.Amount.Amount = "-12.34" }, "49e8b2222809efbcfe2c53cb30e17e5590186cd8ae1ddf389f4d28526343a114"},
		{"no reference", func(s *eb.Transaction) { s.EntryReference = "   " }, "bede80f3ec29f6803c490409bbe0794294530855bff913c8a8c927cc1260845b"},
		{"no counterparty or remittance", func(s *eb.Transaction) {
			s.Creditor = eb.TransactionParty{}
			s.RemittanceInformation = []string{" ", ""}
		}, "e7b5506f4aed73e584ee66b88d0cc4449a05b43ff8b59d178dc085003cbc8f4c"},
		{"nfc text", func(s *eb.Transaction) {
			s.RemittanceInformation = []string{"Café"}
			s.Creditor.Name = "Café Ltd"
		}, "3c795911294d2bef3c185463823ab02dc3a7b065016d6f697878f920d36d110c"},
		{"embedded line break", func(s *eb.Transaction) {
			s.RemittanceInformation = []string{
				"00000000026789907220",
				"TILIASIOINNIN PALVELUMAKSUT        \nAJALTA 1.7-31.7.2026",
			}
			s.Creditor.Name = "OSUUSPANKKI"
		}, "a0d6c23e67cac3821aa6276f32ac36a390c121977a5b6f7508cbd7eab3e0a09d"},
		// The creditor is the bank naming itself (case, spacing and punctuation differ from testBankName), as
		// some banks do on card purchases: the merchant is recovered from the remittance, or the
		// counterparty is absent when the remittance does not carry one. Pinned because the rule
		// re-digests every Enable Banking row it touches.
		{"own bank as creditor, merchant recovered", func(s *eb.Transaction) {
			s.Creditor.Name = "TEST  bank."
			s.RemittanceInformation = []string{"PURCHASE 19/09/26 CORNER SHOP 12 TOWN"}
		}, "c7697967ada281e279dfcf3d526f4594db8663d59a7fffb719d1f45b858b23b5"},
		{"own bank as creditor, no merchant", func(s *eb.Transaction) {
			s.Creditor.Name = "TEST  bank."
			s.RemittanceInformation = []string{"CARD PURCHASE SHOP"}
		}, "9e1b4a217c6670f936296b8169ad837a7a3aae4663a6a8544ae6208f642afaf4"},
	}
	for _, test := range cases {
		source := sourceTransaction()
		test.mutate(&source)
		content, err := normalize(testAccountKey, testBankName, source)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		digest, err := content.Digest()
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if digest != test.want {
			t.Errorf("%s: digest = %q, want %q", test.name, digest, test.want)
		}
	}
}

// The two own-bank golden cases above pin digests; this pins what those digests stand for.
func TestOwnBankCreditorGoldenCasesMeanWhatTheyPin(t *testing.T) {
	t.Parallel()
	for remittance, want := range map[string]string{
		"PURCHASE 19/09/26 CORNER SHOP 12 TOWN": "CORNER SHOP 12 TOWN",
		"CARD PURCHASE SHOP":                    "",
	} {
		source := sourceTransaction()
		source.Creditor.Name = "TEST  bank."
		source.RemittanceInformation = []string{remittance}
		content, err := normalize(testAccountKey, testBankName, source)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if content.CounterpartyName != nil {
			got = *content.CounterpartyName
		}
		if got != want || (want == "") != (content.CounterpartyName == nil) {
			t.Fatalf("%q: counterparty = %q (present %t), want %q", remittance, got, content.CounterpartyName != nil, want)
		}
	}
}
