//go:build !libsqlite3

package sqlcipher

// Bridge must link the pinned SQLCipher library from the private sysroot. Without the
// `libsqlite3` build tag the driver compiles its own bundled plaintext SQLite amalgamation instead,
// which would silently produce an unencrypted database. Failing the build here is the only check
// that runs before any code does, so it names the fix directly.
//
// Build and test with:
//
//	scripts/build-sqlcipher.sh
//	eval "$(scripts/sqlcipher-env.sh)"
func init() {
	runScriptsBuildSqlcipherThenBuildWithTagLibsqlite3()
}
