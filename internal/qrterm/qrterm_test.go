package qrterm

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/pair"
)

// longestOrigin is an origin of exactly the largest size the QR allows: 163 characters.
func longestOrigin(t *testing.T) string {
	t.Helper()
	labels := []string{strings.Repeat("a", 63), strings.Repeat("b", 63)}
	host := strings.Join(labels, ".")
	rest := pair.MaxOriginLen - len("https://") - len(host) - 1
	host += "." + strings.Repeat("c", rest)
	origin := "https://" + host
	if len(origin) != pair.MaxOriginLen || !pair.ValidOrigin(origin) {
		t.Fatalf("origin of %d characters, valid %v", len(origin), pair.ValidOrigin(origin))
	}
	return origin
}

func qrText(t *testing.T, origin string) []byte {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	secret[0] = 1
	text, err := pair.QR{BridgeKey: pub, Origin: origin, Secret: secret}.Text()
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// The QR of the longest origin, at medium error correction, fits an 80-column terminal in every
// style; one character too many is refused before a QR is drawn.
func TestLongestOriginFits80Columns(t *testing.T) {
	text := qrText(t, longestOrigin(t))
	if len(text) != pair.MaxQRText {
		t.Fatalf("the document is %d bytes, want %d", len(text), pair.MaxQRText)
	}
	bits, err := Matrix(text)
	if err != nil {
		t.Fatal(err)
	}
	cols, lines := Size(bits)
	if cols > 80 {
		t.Fatalf("%d columns", cols)
	}
	for _, style := range []Style{Inverted, Plain, Color} {
		drawn := Render(bits, style)
		rows := strings.Split(strings.TrimSuffix(drawn, "\n"), "\n")
		if len(rows) != lines {
			t.Fatalf("%s: %d lines, want %d", style, len(rows), lines)
		}
		for _, row := range rows {
			plain := strings.NewReplacer("\x1b[38;5;16;48;5;231m", "", "\x1b[0m", "").Replace(row)
			if n := utf8.RuneCountInString(plain); n != cols || n > 80 {
				t.Fatalf("%s: a line of %d columns", style, n)
			}
		}
	}
	// Control: an origin one character longer is no valid QR origin at all.
	if pair.ValidOrigin(longestOrigin(t) + "c") {
		t.Fatal("control: a 164-character origin is valid")
	}
}

// Inverted draws exactly the complement of plain: every module that one draws, the other leaves.
func TestInvertedIsTheComplement(t *testing.T) {
	bits, err := Matrix(qrText(t, "https://bridge.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	// Even rows only, so each line holds two full module rows.
	even := bits[:len(bits)-1]
	plain, inverted := []rune(Render(even, Plain)), []rune(Render(even, Inverted))
	complement := map[rune]rune{'█': ' ', ' ': '█', '▀': '▄', '▄': '▀', '\n': '\n'}
	if len(plain) != len(inverted) {
		t.Fatal("different sizes")
	}
	for i := range plain {
		if complement[plain[i]] != inverted[i] {
			t.Fatalf("at %d: plain %q, inverted %q", i, plain[i], inverted[i])
		}
	}
	if _, err := StyleOf("inverted"); err == nil {
		t.Fatal("-r accepts the default's name")
	}
}
