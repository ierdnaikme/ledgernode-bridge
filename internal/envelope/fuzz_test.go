package envelope

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

func FuzzEnvelopeDecode(f *testing.F) {
	fixture := newCryptoFixture(f)
	valid := fixture.seal(f)
	f.Add([]byte{})
	f.Add([]byte(Magic))
	f.Add(valid)

	f.Fuzz(func(t *testing.T, input []byte) {
		result, err := Open(input, fixture.recipientPrivate, fixture.signer.Public().(ed25519.PublicKey), OpenOptions{
			ExpectedConnectorID: fixture.metadata.ConnectorID,
		})
		if err == nil && len(result.Plaintext) > MaxPayloadSize {
			t.Fatalf("Open() returned %d plaintext bytes", len(result.Plaintext))
		}
	})
}

func FuzzExportSchema(f *testing.F) {
	fixture := newCryptoFixture(f)
	header := Header{
		ConnectorID:     fixture.metadata.ConnectorID,
		RecipientKeyID:  [32]byte{1},
		SigningKeyID:    [32]byte{1},
		ExportID:        fixture.metadata.ExportID,
		CreatedAt:       fixture.metadata.CreatedAt,
		ExpiresAt:       fixture.metadata.ExpiresAt,
		PayloadSize:     uint64(len(fixture.payload)),
		EncapsulatedLen: EncapsulatedKeySize,
		CiphertextLen:   uint64(len(fixture.payload) + AEADOverhead),
	}
	f.Add(fixture.payload)
	f.Add([]byte(`{}`))
	f.Add([]byte(`[]`))

	f.Fuzz(func(t *testing.T, input []byte) {
		_ = validatePayloadBinding(input, header)
	})
}

// FuzzSourceContent drives the canonical encoder over provider-shaped text. Anything that
// validates must encode with a stable, cap-respecting framing; anything else must reject.
func FuzzSourceContent(f *testing.F) {
	f.Add("REF-1", "2026-08-01", "10.00", "EUR", "debit", "CARD PURCHASE", "Grocery Store")
	f.Add("", "2026-13-01", "-1", "eur", "transfer", "", "")

	f.Fuzz(func(t *testing.T, reference, bookingDate, amount, currency, direction, remittance, counterparty string) {
		content := TransactionContent{
			SourceAccountKey:      "3f0a1e5c-9d64-4c1b-8a77-2f5c9b0c6d21",
			EntryReference:        &reference,
			BookingDate:           bookingDate,
			Amount:                amount,
			Currency:              currency,
			CreditDebit:           direction,
			Status:                "booked",
			RemittanceInformation: []string{remittance},
			CounterpartyName:      &counterparty,
		}
		canonical, err := content.Canonical()
		if err != nil {
			if _, digestErr := content.Digest(); digestErr == nil {
				t.Fatal("digest accepted content the encoder rejected")
			}
			return
		}
		if !strings.HasPrefix(string(canonical), SourceContentDomain) {
			t.Fatal("canonical encoding lost its domain separator")
		}
		digest, err := content.Digest()
		if err != nil || len(digest) != 64 {
			t.Fatalf("digest = %q, %v", digest, err)
		}
		repeat, err := content.Canonical()
		if err != nil || string(repeat) != string(canonical) {
			t.Fatal("canonical encoding is not deterministic")
		}
	})
}
