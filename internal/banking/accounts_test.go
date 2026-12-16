package banking

import "testing"

func TestMaskIdentifierHidesAccountNumbers(t *testing.T) {
	t.Parallel()
	for input, want := range map[string]string{
		"FI21 1234 5600 000785": "FI •••• 0785",
		"FI2112345600000785":    "FI •••• 0785",
		"12345678901":           "•••• 8901",
		"1234":                  "1234",
		"Everyday account":      "Everyday account",
		"":                      "",
	} {
		if got := MaskIdentifier(input); got != want {
			t.Fatalf("MaskIdentifier(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestDisplayNameFallsBackInOrder(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ name, masked, currency, want string }{
		{" Everyday ", "FI •••• 0785", "EUR", "Everyday"},
		{"  ", "FI •••• 0785", "EUR", "FI •••• 0785"},
		{"", "", "EUR", "EUR account"},
		{"", "", " ", "Account"},
	} {
		if got := DisplayName(test.name, test.masked, test.currency); got != test.want {
			t.Fatalf("DisplayName(%q, %q, %q) = %q, want %q", test.name, test.masked, test.currency, got, test.want)
		}
	}
}
