package banking

import (
	"errors"
	"strings"
	"testing"
)

func TestEscapePathSegmentEncodesProviderIdentifiers(t *testing.T) {
	t.Parallel()
	for input, want := range map[string]string{
		"simple-uid":     "simple-uid",
		"uid/../escape":  "uid%2F..%2Fescape",
		"uid?query=1":    "uid%3Fquery%3D1",
		"uid with space": "uid%20with%20space",
	} {
		escaped, err := EscapePathSegment(input)
		if err != nil || escaped != want {
			t.Fatalf("EscapePathSegment(%q) = %q, %v, want %q", input, escaped, err, want)
		}
	}
	if _, err := EscapePathSegment(""); !errors.Is(err, ErrMalformedResponse) {
		t.Fatal("empty segment must reject")
	}
}

func TestValidTextAllowsLineBreaksButNotOtherControls(t *testing.T) {
	t.Parallel()
	if !ValidText("two\nlines\tand\rmore", 64) {
		t.Fatal("line breaks and tabs must be accepted")
	}
	for _, value := range []string{"bell\a", "nul\x00", "bad\xff", strings.Repeat("a", 65)} {
		if ValidText(value, 64) {
			t.Fatalf("ValidText(%q) accepted", value)
		}
	}
}

func TestValidCountryAndCurrencyRequireUpperCaseLetters(t *testing.T) {
	t.Parallel()
	if !ValidCountry("FI") || ValidCountry("fi") || ValidCountry("FIN") || ValidCountry("F1") {
		t.Fatal("country validation wrong")
	}
	if !ValidCurrency("EUR") || ValidCurrency("eur") || ValidCurrency("EU") || ValidCurrency("EU1") {
		t.Fatal("currency validation wrong")
	}
}
