package banking

import (
	"fmt"
	"unicode"
	"unicode/utf8"
)

// MaxIdentifierLength bounds a provider identifier that is also used as a path segment.
const MaxIdentifierLength = 256

// ValidText accepts well-formed UTF-8 within the rune limit and rejects control characters, except
// the line breaks and tabs that banks embed in account and remittance text.
func ValidText(value string, limit int) bool {
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > limit {
		return false
	}
	for _, character := range value {
		// Banks embed line breaks and tabs in remittance and account text — Finnish service-fee
		// descriptions arrive as two lines in one field. Other control characters have no place in
		// provider text and still reject.
		if character == '\t' || character == '\n' || character == '\r' {
			continue
		}
		if unicode.IsControl(character) {
			return false
		}
	}

	return true
}

// ValidCountry reports whether value is two upper-case ASCII letters.
func ValidCountry(value string) bool {
	return upperLetters(value, 2)
}

// ValidCurrency reports whether value is three upper-case ASCII letters.
func ValidCurrency(value string) bool {
	return upperLetters(value, 3)
}

func upperLetters(value string, length int) bool {
	if len(value) != length {
		return false
	}
	for _, character := range value {
		if character < 'A' || character > 'Z' {
			return false
		}
	}

	return true
}

// EscapePathSegment percent-encodes everything outside the RFC 3986 unreserved set, so a provider
// identifier can never alter the request path.
func EscapePathSegment(value string) (string, error) {
	if value == "" || !ValidText(value, MaxIdentifierLength) {
		return "", ErrMalformedResponse
	}
	escaped := make([]byte, 0, len(value))
	for index := 0; index < len(value); index++ {
		character := value[index]
		switch {
		case character >= 'a' && character <= 'z',
			character >= 'A' && character <= 'Z',
			character >= '0' && character <= '9',
			character == '-', character == '.', character == '_', character == '~':
			escaped = append(escaped, character)
		default:
			escaped = append(escaped, []byte(fmt.Sprintf("%%%02X", character))...)
		}
	}

	return string(escaped), nil
}
