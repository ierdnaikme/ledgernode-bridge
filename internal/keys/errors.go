// Package keys validates key material and keeps it in the vault database.
package keys

import "errors"

var (
	ErrNotFound            = errors.New("key material not found")
	ErrInvalidKey          = errors.New("invalid key material")
	ErrInsecurePermissions = errors.New("insecure key permissions")
	ErrUnsafePath          = errors.New("unsafe key path")
)
