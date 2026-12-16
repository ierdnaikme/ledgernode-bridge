//go:build libsqlite3

package sqlcipher

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
)

// Schema names this package will attach. They are fixed identifiers rather than caller-supplied
// text because a schema name cannot be a bound parameter in ATTACH, DETACH, or sqlcipher_export.
const (
	// CandidateSchema is the encrypted database a rotation or migration writes into.
	CandidateSchema = "candidate"
	// MainSchema is the pool's own keyed database.
	MainSchema = "main"
)

var safeSchemaName = regexp.MustCompile(`^[a-z]+$`)

// schemaSettings are set on every attached schema and read back. A PRAGMA without a schema name
// sets only main, so an attached database would otherwise stay at synchronous = FULL, and the
// rotation exports into one (spec/storage.md, section 1).
var schemaSettings = []struct{ name, set, want string }{
	{"synchronous", "EXTRA", "3"},
	{"secure_delete", "ON", "1"},
}

// applySchemaSettings sets and reads back the per-schema settings of one attached schema.
func (d *Database) applySchemaSettings(ctx context.Context, schema string) error {
	for _, s := range schemaSettings {
		if _, err := d.ExecContext(ctx, `PRAGMA `+schema+`.`+s.name+` = `+s.set); err != nil {
			return fmt.Errorf("set %s.%s: %w", schema, s.name, err)
		}
		var got string
		if err := d.QueryRowContext(ctx, `PRAGMA `+schema+`.`+s.name).Scan(&got); err != nil {
			return fmt.Errorf("read %s.%s: %w", schema, s.name, err)
		}
		if got != s.want {
			return fmt.Errorf("%s.%s is %q, want %q", schema, s.name, got, s.want)
		}
	}
	return nil
}

// AttachEncrypted attaches a database under its own key.
//
// The key is bound as a statement parameter, so it never appears in SQL text, in a prepared
// statement cache, or in an error string. SQLCipher has no schema-scoped key API this driver
// exposes, so a keyed ATTACH is the only route.
func (d *Database) AttachEncrypted(ctx context.Context, schema, path string, key [KeySize]byte) error {
	if err := checkSchema(schema); err != nil {
		return err
	}
	if allZero(key[:]) {
		return errors.New("refusing to attach with a zero key")
	}
	raw := rawKeyLiteral(key)
	defer wipe(raw)

	if _, err := d.ExecContext(ctx, `ATTACH DATABASE ? AS `+schema+` KEY ?`, path, string(raw)); err != nil {
		return fmt.Errorf("attach encrypted database: %w", err)
	}

	return d.detachAfter(ctx, schema, d.applySchemaSettings(ctx, schema))
}

// AttachEncryptedReadOnly attaches an encrypted database through a file URI opened in read-only
// mode, for reading a database that must not change, such as a generation kept for a rollback.
func (d *Database) AttachEncryptedReadOnly(ctx context.Context, schema, path string, key [KeySize]byte) error {
	if err := checkSchema(schema); err != nil {
		return err
	}
	if allZero(key[:]) {
		return errors.New("refusing to attach with a zero key")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve read-only attach path: %w", err)
	}
	uri := (&url.URL{Scheme: "file", Path: absolute}).String() + "?mode=ro"
	raw := rawKeyLiteral(key)
	defer wipe(raw)
	if _, err := d.ExecContext(ctx, `ATTACH DATABASE ? AS `+schema+` KEY ?`, uri, string(raw)); err != nil {
		return fmt.Errorf("attach encrypted database read-only: %w", err)
	}

	return nil
}

// detachAfter detaches a schema whose settings could not be applied, so it is never used at FULL.
func (d *Database) detachAfter(ctx context.Context, schema string, err error) error {
	if err == nil {
		return nil
	}
	if _, detachErr := d.ExecContext(ctx, `DETACH DATABASE `+schema); detachErr != nil {
		return errors.Join(err, detachErr)
	}
	return err
}

// Detach releases an attached database.
func (d *Database) Detach(ctx context.Context, schema string) error {
	if err := checkSchema(schema); err != nil {
		return err
	}
	if _, err := d.ExecContext(ctx, `DETACH DATABASE `+schema); err != nil {
		return fmt.Errorf("detach database: %w", err)
	}

	return nil
}

// Export copies one attached schema into another with sqlcipher_export. Rotation and migration use
// it because an in-place PRAGMA rekey has no single crash-safe commit point.
func (d *Database) Export(ctx context.Context, target, source string) error {
	if err := checkSchema(target); err != nil {
		return err
	}
	if err := checkSchema(source); err != nil {
		return err
	}
	if target == source {
		return errors.New("refusing to export a schema onto itself")
	}
	if _, err := d.ExecContext(ctx, `SELECT sqlcipher_export(?, ?)`, target, source); err != nil {
		return fmt.Errorf("export schema: %w", err)
	}

	return nil
}

// CheckSchemaIntegrity runs both integrity checks against one attached schema.
func CheckSchemaIntegrity(ctx context.Context, database *sql.DB, schema string) error {
	if err := checkSchema(schema); err != nil {
		return err
	}
	var result string
	if err := database.QueryRowContext(ctx, `PRAGMA `+schema+`.integrity_check`).Scan(&result); err != nil {
		return fmt.Errorf("run integrity check: %w", err)
	}
	if result != "ok" {
		return fmt.Errorf("integrity check reported %q", result)
	}
	rows, err := database.QueryContext(ctx, `PRAGMA `+schema+`.cipher_integrity_check`)
	if err != nil {
		return fmt.Errorf("run cipher integrity check: %w", err)
	}
	defer func() { _ = rows.Close() }()
	problems := 0
	for rows.Next() {
		problems++
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate cipher integrity check: %w", err)
	}
	if problems > 0 {
		return fmt.Errorf("cipher integrity check reported %d problems", problems)
	}

	return nil
}

func checkSchema(schema string) error {
	if !safeSchemaName.MatchString(schema) {
		return fmt.Errorf("unsupported schema name %q", schema)
	}

	return nil
}
