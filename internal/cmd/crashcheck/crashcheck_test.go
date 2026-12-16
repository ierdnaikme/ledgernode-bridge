//go:build fakebank

package main

import (
	"context"
	"os"
	"testing"
)

// The test binary is its own child: the driver runs os.Args[0] with the child variable set.
func TestMain(m *testing.M) {
	if os.Getenv(childEnv) == "1" {
		os.Exit(childMain(os.Args[1:]))
	}
	if err := os.Setenv("LNB_TEST_ARGON2_KIB", "8192"); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

func run(t *testing.T, mode string, ops ...string) []Result {
	t.Helper()
	results, err := Run(context.Background(), os.Args[0], mode, ops, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return results
}

func failures(results []Result) (n int) {
	for _, r := range results {
		n += len(r.Failures)
	}
	return n
}

// A short run on every push; scripts/crashcheck.sh runs every operation in every mode.
func TestKillAndIOErrorAtEveryPoint(t *testing.T) {
	for _, c := range []struct {
		mode string
		ops  []string
	}{
		{ModeKill, []string{"marker", "open-close", "outbox-ack", "migrate"}},
		{ModeIOError, []string{"marker"}},
		{ModePowerCut, []string{"marker"}},
	} {
		for _, r := range run(t, c.mode, c.ops...) {
			if len(r.Points) == 0 {
				t.Errorf("%s %s passed no point", c.mode, r.Op)
			}
			for _, f := range r.Failures {
				t.Errorf("%s %s: %s", c.mode, r.Op, f)
			}
		}
	}
}

// The control: with one known step broken (the checksum file removed before the open marks are
// written), the same run must fail, or the harness proves nothing.
func TestControlBrokenStepFails(t *testing.T) {
	t.Setenv("LNB_TEST_MUTANT", "checksums-before-marks")
	if n := failures(run(t, ModeKill, "open-close")); n == 0 {
		t.Fatal("the broken step went unnoticed")
	}
}

// Control for the outbox: deleting stored statements before writing the new manifest must be
// caught by front's decision check after a crash between the two.
func TestControlOutboxBrokenStepFails(t *testing.T) {
	t.Setenv("LNB_TEST_MUTANT", "statements-before-manifest")
	if n := failures(run(t, ModeKill, "outbox-ack")); n == 0 {
		t.Fatal("deleting statements before writing the manifest went unnoticed")
	}
}

func TestFullDiskAtEveryPoint(t *testing.T) {
	dir := os.Getenv("LNB_CRASHCHECK_SMALL_FS")
	if dir == "" {
		t.Skip("not run: set LNB_CRASHCHECK_SMALL_FS to a size-limited tmpfs (scripts/crashcheck.sh does)")
	}
	results, err := Run(context.Background(), os.Args[0], ModeFullDisk,
		[]string{"open-close", "change-passphrase", "outbox-build", "outbox-ack", "outbox-reject", "outbox-repair"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		for _, f := range r.Failures {
			t.Errorf("fulldisk %s: %s", r.Op, f)
		}
	}
}
