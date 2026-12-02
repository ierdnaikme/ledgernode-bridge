//go:build libsqlite3

package sqlcipher

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// Bridge links one exact SQLCipher build. These values must move together with
// scripts/sqlcipher-pins.env; the packaging gate fails loudly if they drift apart.
const (
	// ExpectedVersion is the pinned SQLCipher release.
	ExpectedVersion = "4.17.0"
	// ExpectedEdition is the licensed edition this project ships.
	ExpectedEdition = "community"
	// ExpectedProvider is the pinned cryptographic provider.
	ExpectedProvider = "openssl"
	// ExpectedProviderVersion is the exact pinned provider build reported by SQLCipher.
	ExpectedProviderVersion = "OpenSSL 3.5.7 9 Jun 2026"
)

// requiredSettings are the cipher settings every open database must report. `cipher_settings`
// returns the authoritative list for the connection, so an ordinary SQLite library or a downgraded
// cipher configuration cannot satisfy it.
var requiredSettings = []string{
	"PRAGMA kdf_iter = 256000;",
	"PRAGMA cipher_page_size = 4096;",
	"PRAGMA cipher_use_hmac = 1;",
	"PRAGMA cipher_plaintext_header_size = 0;",
	"PRAGMA cipher_hmac_algorithm = HMAC_SHA512;",
	"PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;",
}

// requiredPragmas are the durability and confidentiality settings applied by the connection hook,
// re-read here so a silently ignored pragma cannot reach a caller.
var requiredPragmas = map[string]string{
	"cipher_memory_security": "1",
	"cipher_log_level":       "NONE",
	"foreign_keys":           "1",
	"journal_mode":           "delete",
	"synchronous":            "3",
	"temp_store":             "2",
	"secure_delete":          "1",
}

// Settings reports the cipher identity of an open database for local inspection and gate output.
type Settings struct {
	Version         string
	Provider        string
	ProviderVersion string
	CipherStatus    string
	CipherSettings  []string
}

// assertCipher proves the connection is SQLCipher with the pinned cipher and provider before any
// schema query, migration, or repair runs. None of these statements reads a database page, so this
// distinguishes a substituted library from a wrong key.
func assertCipher(ctx context.Context, database *sql.DB) error {
	settings, err := ReadSettings(ctx, database)
	if err != nil {
		return err
	}
	if settings.Version != ExpectedVersion+" "+ExpectedEdition {
		return fmt.Errorf("unexpected cipher version %q, want %s %s",
			settings.Version, ExpectedVersion, ExpectedEdition)
	}
	if settings.Provider != ExpectedProvider {
		return fmt.Errorf("unexpected cipher provider %q, want %s", settings.Provider, ExpectedProvider)
	}
	if settings.ProviderVersion != ExpectedProviderVersion {
		return fmt.Errorf("unexpected cipher provider version %q, want %q",
			settings.ProviderVersion, ExpectedProviderVersion)
	}
	if settings.CipherStatus != "1" {
		return fmt.Errorf("cipher status is %q, want 1", settings.CipherStatus)
	}
	for _, required := range requiredSettings {
		if !containsSetting(settings.CipherSettings, required) {
			return fmt.Errorf("missing required cipher setting %q", required)
		}
	}
	for pragma, expected := range requiredPragmas {
		var actual string
		if err := database.QueryRowContext(ctx, "PRAGMA "+pragma).Scan(&actual); err != nil {
			return fmt.Errorf("read %s: %w", pragma, err)
		}
		if !strings.EqualFold(actual, expected) {
			return fmt.Errorf("pragma %s is %q, want %q", pragma, actual, expected)
		}
	}

	return nil
}

// assertReadableSchema proves the supplied key actually opens this database. Every cipher assertion
// above succeeds without touching a page, so this is the check a wrong key, a plaintext file, or a
// corrupt header fails.
func assertReadableSchema(ctx context.Context, database *sql.DB) error {
	var objects int
	if err := database.QueryRowContext(ctx,
		"SELECT count(*) FROM sqlite_schema").Scan(&objects); err != nil {
		return ErrNotEncrypted
	}

	return nil
}

// ReadSettings returns the cipher identity of an open database.
func ReadSettings(ctx context.Context, database *sql.DB) (Settings, error) {
	var settings Settings
	for _, item := range []struct {
		pragma string
		target *string
	}{
		{pragma: "cipher_version", target: &settings.Version},
		{pragma: "cipher_provider", target: &settings.Provider},
		{pragma: "cipher_provider_version", target: &settings.ProviderVersion},
		{pragma: "cipher_status", target: &settings.CipherStatus},
	} {
		if err := database.QueryRowContext(ctx, "PRAGMA "+item.pragma).Scan(item.target); err != nil {
			return Settings{}, fmt.Errorf("read %s: %w", item.pragma, err)
		}
		if *item.target == "" {
			return Settings{}, fmt.Errorf("empty %s", item.pragma)
		}
	}
	rows, err := database.QueryContext(ctx, "PRAGMA cipher_settings")
	if err != nil {
		return Settings{}, fmt.Errorf("read cipher settings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return Settings{}, fmt.Errorf("scan cipher settings: %w", err)
		}
		settings.CipherSettings = append(settings.CipherSettings, value)
	}
	if err := rows.Err(); err != nil {
		return Settings{}, fmt.Errorf("iterate cipher settings: %w", err)
	}

	return settings, nil
}

// CheckIntegrity runs both the ordinary and the cipher integrity checks. It reads every page, so it
// runs after a migration or a rotation, at setup and when a copy is accepted, but not on every open,
// where a phone's sync would have to wait for it.
//
// `cipher_integrity_check` reports one row per problem, so a healthy database returns none.
func CheckIntegrity(ctx context.Context, database *sql.DB) error {
	var result string
	if err := database.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result); err != nil {
		return fmt.Errorf("run integrity check: %w", err)
	}
	if !strings.EqualFold(result, "ok") {
		return fmt.Errorf("integrity check reported %q", result)
	}
	rows, err := database.QueryContext(ctx, "PRAGMA cipher_integrity_check")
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

func containsSetting(settings []string, required string) bool {
	for _, setting := range settings {
		if strings.EqualFold(strings.TrimSpace(setting), required) {
			return true
		}
	}

	return false
}
