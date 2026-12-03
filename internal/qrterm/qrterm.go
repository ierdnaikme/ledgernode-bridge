// Package qrterm draws the pairing QR in a terminal (spec/operations.md, section 4): medium error
// correction, two module rows per line of text and one module per column, with the 4-module quiet
// zone. By default the light modules are drawn in the terminal's text colour, which reads on dark and
// light themes alike.
package qrterm

import (
	"fmt"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

// Style is how the modules are drawn.
type Style string

const (
	// Inverted draws light modules with the text colour: the default.
	Inverted Style = "inverted"
	// Plain draws dark modules with the text colour, for a terminal where the inverted QR doesn't scan.
	Plain Style = "plain"
	// Color draws black on white with 256-colour codes, whatever the theme.
	Color Style = "color"
)

// StyleOf reads the value of pair's -r option: plain or color.
func StyleOf(name string) (Style, error) {
	switch Style(name) {
	case Plain, Color:
		return Style(name), nil
	}
	return "", fmt.Errorf("unknown QR style %q: use plain or color", name)
}

// Matrix is the QR of text at medium error correction, quiet zone included: true is a dark module.
func Matrix(text []byte) ([][]bool, error) {
	q, err := qrcode.New(string(text), qrcode.Medium)
	if err != nil {
		return nil, err
	}
	return q.Bitmap(), nil
}

// Draw returns the QR of text as lines of text, each ended by a newline.
func Draw(text []byte, style Style) (string, error) {
	bits, err := Matrix(text)
	if err != nil {
		return "", err
	}
	return Render(bits, style), nil
}

// Render draws a matrix.
func Render(bits [][]bool, style Style) string {
	var b strings.Builder
	on := func(dark bool) bool { return dark != (style == Inverted) }
	for y := 0; y < len(bits); y += 2 {
		if style == Color {
			b.WriteString("\x1b[38;5;16;48;5;231m")
		}
		for x := range bits[y] {
			// Below an odd last row is the terminal's background: nothing is drawn there.
			top, bottom := on(bits[y][x]), false
			if y+1 < len(bits) {
				bottom = on(bits[y+1][x])
			}
			b.WriteString(glyph(top, bottom))
		}
		if style == Color {
			b.WriteString("\x1b[0m")
		}
		b.WriteString("\n")
	}
	return b.String()
}

func glyph(top, bottom bool) string {
	switch {
	case top && bottom:
		return "█"
	case top:
		return "▀"
	case bottom:
		return "▄"
	}
	return " "
}

// Size is what a terminal needs to show a matrix: columns and lines.
func Size(bits [][]bool) (cols, lines int) { return len(bits[0]), (len(bits) + 1) / 2 }
