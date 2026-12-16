package eb

import "testing"

func TestAccountAliasesDeduplicateAndDropEmptyValues(t *testing.T) {
	t.Parallel()
	aliases := Account{
		IdentificationHash:   "hash-a",
		IdentificationHashes: []string{"hash-a", " ", "hash-b", "hash-b"},
	}.Aliases()
	if len(aliases) != 2 || aliases[0] != "hash-a" || aliases[1] != "hash-b" {
		t.Fatalf("aliases = %v", aliases)
	}
	if len(Account{}.Aliases()) != 0 {
		t.Fatal("an account without hashes must produce no aliases")
	}
}

func TestAccountNeutralCarriesAliasesAndMaskedIBAN(t *testing.T) {
	t.Parallel()
	neutral := Account{
		UID: "uid", Name: "Main", Currency: "EUR",
		Identification:       accountIdentification{IBAN: "FI2112345600000785"},
		IdentificationHash:   "hash-a",
		IdentificationHashes: []string{"hash-a", "hash-b"},
	}.neutral()
	if neutral.UID != "uid" || neutral.Name != "Main" || neutral.Currency != "EUR" ||
		neutral.MaskedIdentifier != "FI •••• 0785" || neutral.PrimaryAlias != "hash-a" ||
		len(neutral.Aliases) != 2 || neutral.Aliases[1] != "hash-b" {
		t.Fatalf("neutral = %+v", neutral)
	}
}
