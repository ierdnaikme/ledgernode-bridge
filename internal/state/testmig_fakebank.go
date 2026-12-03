//go:build fakebank

package state

import "os"

// extraMigration is a test-only schema step enabled by LNB_TEST_EXTRA_MIGRATION=1 to test
// upgrading into a new generation with keep and rolling back to the previous schema.
var extraMigration = Migration{
	Version: 5,
	Name:    "test_upgrade",
	SQL:     `CREATE TABLE test_upgrade_marker (id INTEGER PRIMARY KEY) STRICT;`,
}

func activeMigrations() []Migration {
	if os.Getenv("LNB_TEST_EXTRA_MIGRATION") == "1" {
		out := make([]Migration, len(compiled)+1)
		copy(out, compiled)
		out[len(compiled)] = extraMigration
		return out
	}
	return compiled
}
