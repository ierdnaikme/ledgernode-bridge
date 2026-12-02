// Package strictjson decodes attacker-controlled JSON objects under exact-shape rules: a bounded
// size, valid UTF-8, no unknown fields, exact member-name spelling, no duplicate keys at any depth,
// and no trailing content. Every frozen protocol document in this repository is parsed through it so
// one reviewed parser owns the hostile-input rules.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

// ErrInvalid reports any shape violation. It is one value so a caller cannot leak which rule failed.
var ErrInvalid = errors.New("invalid json document")

var unmarshalerType = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()

// Decode parses one JSON object of at most maxSize bytes into destination.
func Decode(input []byte, maxSize int, destination any) error {
	if len(input) == 0 || len(input) > maxSize || !utf8.Valid(input) {
		return ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return ErrInvalid
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}

	return checkMembers(input, reflect.TypeOf(destination))
}

// HasDuplicateKeys reports whether input is anything other than one JSON object with unique
// top-level keys. Go's decoder silently accepts a repeated member.
func HasDuplicateKeys(input []byte) bool {
	var raw map[string]json.RawMessage

	return checkObject(input, reflect.TypeOf(&raw).Elem()) != nil
}

// checkMembers walks the document beside the destination type. Go matches struct tags
// case-insensitively, so a decoded document may still spell its members differently from the frozen
// contract; this walk requires the exact spelling and rejects duplicates at every depth.
func checkMembers(raw []byte, destination reflect.Type) error {
	for destination != nil && (destination.Kind() == reflect.Pointer || destination.Kind() == reflect.Interface) {
		destination = destination.Elem()
	}
	if destination == nil {
		return nil
	}
	switch destination.Kind() {
	case reflect.Struct:
		return checkObject(raw, destination)
	case reflect.Slice, reflect.Array:
		if opaque(destination) {
			return nil
		}

		return checkArray(raw, destination.Elem())
	default:
		return nil
	}
}

func checkObject(raw []byte, destination reflect.Type) error {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	fields, allowAnyName := memberFields(destination)
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return ErrInvalid
	}
	seen := make(map[string]struct{})
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return ErrInvalid
		}
		name, ok := keyToken.(string)
		if !ok {
			return ErrInvalid
		}
		if _, duplicate := seen[name]; duplicate {
			return ErrInvalid
		}
		seen[name] = struct{}{}
		fieldType, known := fields[name]
		if !known && !allowAnyName {
			return ErrInvalid
		}
		var member json.RawMessage
		if err := decoder.Decode(&member); err != nil {
			return ErrInvalid
		}
		if err := checkMembers(member, fieldType); err != nil {
			return err
		}
	}
	if _, err := decoder.Token(); err != nil {
		return ErrInvalid
	}

	return nil
}

func checkArray(raw []byte, element reflect.Type) error {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	var members []json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return ErrInvalid
	}
	for _, member := range members {
		if err := checkMembers(member, element); err != nil {
			return err
		}
	}

	return nil
}

// memberFields maps each exact JSON member name to the type it decodes into. A map destination
// accepts any name, which is how HasDuplicateKeys reuses this walk for duplicate detection alone.
func memberFields(destination reflect.Type) (map[string]reflect.Type, bool) {
	if destination.Kind() == reflect.Map {
		return nil, true
	}
	fields := make(map[string]reflect.Type, destination.NumField())
	for index := range destination.NumField() {
		field := destination.Field(index)
		if field.PkgPath != "" {
			continue
		}
		tag := field.Tag.Get("json")
		name, _, _ := strings.Cut(tag, ",")
		if name == "-" && !strings.Contains(tag, ",") {
			continue
		}
		if name == "" {
			if field.Anonymous {
				embedded, anyName := memberFields(field.Type)
				if anyName {
					return nil, true
				}
				for embeddedName, embeddedType := range embedded {
					fields[embeddedName] = embeddedType
				}

				continue
			}
			name = field.Name
		}
		fields[name] = field.Type
	}

	return fields, false
}

// opaque reports whether a type decodes itself, so the walk must not descend into it.
func opaque(destination reflect.Type) bool {
	return destination.Implements(unmarshalerType) ||
		reflect.PointerTo(destination).Implements(unmarshalerType) ||
		destination.Elem().Kind() == reflect.Uint8
}
