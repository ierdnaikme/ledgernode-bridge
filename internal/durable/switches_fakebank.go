//go:build fakebank

package durable

import "os"

// mutant names one known step to break, from LNB_TEST_MUTANT, so a harness can show that it notices.
// It exists only in a build with the fakebank tag.
func mutant(name string) bool { return os.Getenv("LNB_TEST_MUTANT") == name }
