package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

// An upgrade is a schema migration into a new generation that keeps the previous one for a rollback
// (spec/storage.md, section 7). The fakebank build has a test-only migration behind an environment
// switch: without it the binary is the one before the upgrade, with it the one after.
const upgradeEnv = "LNB_TEST_EXTRA_MIGRATION"

func setUpgraded(on bool) error {
	if on {
		return os.Setenv(upgradeEnv, "1")
	}
	return os.Unsetenv(upgradeEnv)
}

// keepRule says what the pointer's keep may name once the next open has run.
type keepRule int

const (
	// keepNone: nothing is kept; the current generation is the only one.
	keepNone keepRule = iota
	// keepBefore: the generation from before the upgrade is kept beside the current one.
	keepBefore
	// keepEither: the generation from before the upgrade is kept, or keeping has ended.
	keepEither
)

func init() {
	operations["migrate"] = operation{
		paired:  true,
		upgrade: true,
		keep:    keepBefore,
		run: func(ctx context.Context, h *harness) error {
			s, err := vault.Open(ctx, h.root, vault.Passphrase([]byte(h.st.Passphrase)), h.now)
			if err != nil {
				return err
			}
			return s.Close()
		},
		check: checkMigrated,
	}
	// The first delivery built after an upgrade ends keeping the previous generation.
	operations["keep"] = operation{
		paired:  true,
		upgrade: true,
		keep:    keepEither,
		setup: func(ctx context.Context, h *harness) error {
			if err := setUpgraded(true); err != nil {
				return err
			}
			// The open upgrades, and the rows for three batches go into the new generation.
			return setupOutboxRows(ctx, h)
		},
		run:        runOutboxBuild,
		beforeOpen: checkOutboxBuildBeforeOpen,
		check: func(ctx context.Context, h *harness, current *gate.Gate, pass string) error {
			if err := checkOutboxBuildAfterOpen(ctx, h, current, pass); err != nil {
				return err
			}
			if err := checkMigrated(ctx, h, current, pass); err != nil {
				return err
			}
			p, err := h.root.ReadPointer()
			if err != nil {
				return err
			}
			m, _, err := h.frontState()
			if err != nil {
				return err
			}
			if p.Keep == "" && m == nil {
				return errors.New("keeping ended, but no delivery was built")
			}
			return nil
		},
	}
}

// checkMigrated: the current generation has the upgraded schema.
func checkMigrated(ctx context.Context, h *harness, _ *gate.Gate, pass string) error {
	s, err := vault.Open(ctx, h.root, vault.Passphrase([]byte(pass)), h.now)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	var n int
	if err := s.DB().QueryRowContext(ctx,
		`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'test_upgrade_marker'`).Scan(&n); err != nil {
		return err
	}
	if n != 1 {
		return errors.New("the open did not finish the upgrade: the current generation has the old schema")
	}
	return nil
}

// checkGenerations: the generations on disk are the current one and, where the rule allows, the one
// kept from before the upgrade; nothing else.
func checkGenerations(rule keepRule, before string, p vaultfs.Pointer, gens []vaultfs.Generation) error {
	switch {
	case rule == keepNone && p.Keep != "":
		return fmt.Errorf("the pointer keeps %s, but nothing should be kept", p.Keep)
	case rule == keepBefore && string(p.Keep) != before:
		return fmt.Errorf("the pointer keeps %q, want the generation from before the upgrade %s", p.Keep, before)
	case rule == keepEither && p.Keep != "" && string(p.Keep) != before:
		return fmt.Errorf("the pointer keeps %s, want nothing or the generation from before the upgrade %s", p.Keep, before)
	}
	want := []vaultfs.Generation{p.Current}
	if p.Keep != "" {
		if p.Keep == p.Current {
			return fmt.Errorf("the pointer keeps its current generation: %+v", p)
		}
		want = append(want, p.Keep)
	}
	got := slices.Clone(gens)
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(want, got) {
		return fmt.Errorf("want the generations %v (pointer %+v), found %v", want, p, gens)
	}
	return nil
}

// rollBackToKept shows that the kept generation is complete: a rollback points to it, and the binary
// from before the upgrade opens it. It runs last, since it changes what the operation left.
func (h *harness) rollBackToKept(ctx context.Context, pass string, kept vaultfs.Generation) error {
	back, err := vault.Rollback(ctx, h.root)
	if err != nil {
		return fmt.Errorf("rollback to the kept generation: %w", err)
	}
	if back != kept {
		return fmt.Errorf("rollback went to %s, want the kept %s", back, kept)
	}
	if err := setUpgraded(false); err != nil {
		return err
	}
	s, err := vault.Open(ctx, h.root, vault.Passphrase([]byte(pass)), h.now)
	if err != nil {
		return fmt.Errorf("the binary from before the upgrade does not open the kept generation: %w", err)
	}
	rerr := s.RotateError()
	if err := s.Close(); err != nil {
		return err
	}
	if rerr != nil {
		return fmt.Errorf("after the rollback a rotation is still owed: %w", rerr)
	}
	p, err := h.root.ReadPointer()
	if err != nil {
		return err
	}
	gens, err := h.root.Generations()
	if err != nil {
		return err
	}
	if p.Current != kept || p.Keep != "" || len(gens) != 1 || gens[0] != kept {
		return fmt.Errorf("after the rollback: pointer %+v, generations %v", p, gens)
	}
	return nil
}
