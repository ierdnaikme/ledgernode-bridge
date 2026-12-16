package vault

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/sqlcipher"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

// ErrNothingToRollBack reports a rollback when no kept generation exists.
var ErrNothingToRollBack = errors.New("vault: no kept generation to roll back to")

// migrateToNewGeneration runs pending schema migrations into a new generation while keeping the old
// generation in pointer.keep for rollback (spec/storage.md, section 7).
func (s *Session) migrateToNewGeneration(ctx context.Context, oldDB *sqlcipher.Database, key [32]byte, now time.Time) (*sqlcipher.Database, error) {
	if err := s.checkRoom(RotationSlack); err != nil {
		return nil, err
	}

	oldGen := s.pointer.Current
	newGen := vaultfs.NewGeneration()
	if err := durable.Mkdir("migration-gen", s.root.GenerationDir(newGen), vaultfs.DirMode); err != nil {
		return nil, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = durable.RemoveAll("migration-gen", s.root.GenerationDir(newGen))
		}
	}()

	if err := oldDB.AttachEncrypted(ctx, sqlcipher.CandidateSchema, s.root.DatabasePath(newGen), key); err != nil {
		return nil, fmt.Errorf("vault: attach migration database: %w", err)
	}
	exportErr := oldDB.Export(ctx, sqlcipher.CandidateSchema, sqlcipher.MainSchema)
	detachErr := oldDB.Detach(ctx, sqlcipher.CandidateSchema)
	if exportErr != nil {
		return nil, fmt.Errorf("vault: export database for migration: %w", exportErr)
	}
	if detachErr != nil {
		return nil, fmt.Errorf("vault: detach migration database: %w", detachErr)
	}
	newDB, err := sqlcipher.Open(ctx, s.root.DatabasePath(newGen), key)
	if err != nil {
		return nil, fmt.Errorf("vault: open migrated database: %w", err)
	}
	if err := state.Migrate(ctx, newDB.DB, now); err != nil {
		_ = newDB.Close()
		return nil, err
	}
	if err := sqlcipher.CheckIntegrity(ctx, newDB.DB); err != nil {
		_ = newDB.Close()
		return nil, fmt.Errorf("vault: migrated database integrity: %w", err)
	}
	if err := s.checkDatabase(ctx, newDB); err != nil {
		_ = newDB.Close()
		return nil, err
	}
	if err := gate.Publish(s.root, newGen, s.gate); err != nil {
		_ = newDB.Close()
		return nil, err
	}
	// Close the old database and certify the old generation so rollback finds a clean copy.
	if err := oldDB.Close(); err != nil {
		_ = newDB.Close()
		return nil, err
	}
	if err := s.root.WriteChecksums(oldGen); err != nil {
		_ = newDB.Close()
		return nil, err
	}
	// Certify the new generation before flipping the pointer.
	if err := s.root.WriteChecksums(newGen); err != nil {
		_ = newDB.Close()
		return nil, err
	}

	next := vaultfs.Pointer{Current: newGen, Keep: oldGen}
	if err := s.root.WritePointer(next); err != nil {
		_ = newDB.Close()
		// Whether the flip happened is the pointer's to say: an error after the rename, such as a
		// failed directory sync, leaves it naming the new generation, which must then stay. Remove
		// the new generation only while the pointer still names the old one; Start removes any
		// generation the pointer doesn't name.
		if p, readErr := s.root.ReadPointer(); readErr != nil || p.Current != oldGen {
			cleanup = false
		}
		return nil, err
	}
	cleanup = false
	s.pointer = next
	// The new generation stays open now; open marks are already in place.
	_ = durable.Remove("checksums", s.root.ChecksumsPath(newGen))
	return newDB, nil
}

// endKeep drops the kept pre-upgrade generation after the first delivery succeeds (spec/storage.md,
// section 7).
func (s *Session) endKeep() error {
	if s.pointer.Keep == "" {
		return nil
	}
	oldKeep := s.pointer.Keep
	next := vaultfs.Pointer{Current: s.pointer.Current}
	if err := s.root.WritePointer(next); err != nil {
		return err
	}
	s.pointer = next
	return durable.RemoveAll("generation", s.root.GenerationDir(oldKeep))
}

// Rollback points the vault back to the generation kept before an upgrade, certifies it, and
// removes the newer generation (spec/storage.md, section 7). It needs no key and leaves /identity
// (including revoke markers) untouched.
func Rollback(ctx context.Context, root vaultfs.Root) (vaultfs.Generation, error) {
	if !root.HasVault() {
		return "", vaultfs.ErrNoVault
	}
	lock, err := acquireLock(ctx, root)
	if err != nil {
		return "", err
	}
	defer lock.release()

	p, err := root.ReadPointer()
	if err != nil {
		return "", err
	}
	if p.Keep == "" {
		return "", ErrNothingToRollBack
	}
	g, err := gate.ReadFile(root, p.Keep)
	if err != nil {
		return "", fmt.Errorf("vault: read kept gate: %w", err)
	}
	if _, err := os.Lstat(root.DatabasePath(p.Keep)); err != nil {
		return "", fmt.Errorf("vault: kept database missing: %w", err)
	}
	if err := root.WriteChecksums(p.Keep); err != nil {
		return "", err
	}
	if err := root.WritePointer(vaultfs.Pointer{Current: p.Keep}); err != nil {
		return "", err
	}
	// The marks go only once the pointer names the certified generation: removed first, a failed
	// pointer write would leave the current generation with neither checksums nor marks, which the
	// next open refuses as a torn copy.
	_ = removeMarks(root, g.ConnectorID)
	_ = durable.RemoveAll("generation", root.GenerationDir(p.Current))
	return p.Keep, nil
}

// Reset deletes everything inside /data and /identity while preserving the mount-point directories
// themselves (spec/operations.md, section 4).
func Reset(ctx context.Context, root vaultfs.Root) error {
	if root.HasVault() {
		lock, err := acquireLock(ctx, root)
		if err != nil {
			return err
		}
		defer lock.release()
	}
	for _, dir := range []string{root.Data, root.Identity} {
		if dir == "" {
			continue
		}
		entries, err := os.ReadDir(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("vault: read %s: %w", dir, err)
		}
		for _, e := range entries {
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				return fmt.Errorf("vault: remove %s: %w", e.Name(), err)
			}
		}
	}
	return nil
}
