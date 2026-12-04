package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/outbox"
	protooutbox "github.com/ierdnaikme/ledgernode-bridge/internal/proto/outbox"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// RestoredCopy reports that this open found the outbox newer than the database: an older copy of
// the vault was put back beside it. Nothing from the outbox was applied, and nothing is fetched or
// built; the phone is asked to pair again (spec/storage.md, section 5, step 6).
func (s *Session) RestoredCopy() bool { return s.restoredCopy }

// pairedRecipient returns the pairing's recipient id; ok is false when nothing is paired.
func (s *Session) pairedRecipient(ctx context.Context) (wire.UUID, bool, error) {
	var b []byte
	err := s.db.QueryRowContext(ctx, `SELECT recipient_id FROM pairing WHERE singleton = 1`).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return wire.UUID{}, false, nil
	}
	if err != nil {
		return wire.UUID{}, false, fmt.Errorf("vault: read the pairing: %w", err)
	}
	return wire.UUID(b), true, nil
}

// checkRestoredCopy compares the manifest on disk with the database. The database commits before
// a manifest is written, so a manifest of a higher version than the database's is possible only
// when an older copy of the vault was put back beside a newer outbox. A manifest that does not
// verify with the bank-data key proves nothing; the repair writes it again.
func (s *Session) checkRestoredCopy(ctx context.Context) error {
	recipient, paired, err := s.pairedRecipient(ctx)
	if err != nil || !paired {
		return err
	}
	signed, err := readCapped(s.root.ManifestPath(recipient), wire.MaxSignedDocument)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	key, err := state.ReadSigningKey(ctx, s.db.DB)
	if err != nil {
		return err
	}
	defer wire.Wipe(key)
	m, _, err := protooutbox.OpenManifest(key.Public().(ed25519.PublicKey), signed)
	if err != nil || m.RecipientID != recipient || m.ConnectorID != s.gate.ConnectorID {
		return nil //nolint:nilerr // a manifest that doesn't verify is not evidence of anything
	}
	var version int64
	err = s.db.QueryRowContext(ctx, `SELECT manifest_version FROM pairing_outbox WHERE recipient_id = ?`,
		recipient.Bytes()).Scan(&version)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("vault: read the manifest version: %w", err)
	}
	if m.Version > uint64(max(version, 0)) {
		s.restoredCopy = true
	}
	return nil
}

// RepairOutcome is what repairing the outbox did.
type RepairOutcome struct {
	// Discarded reports a half-built delivery deleted; Voided an open one whose waiting files were
	// missing or damaged.
	Discarded, Voided bool
}

// repairOutbox repairs what a crash or a damaged disk left (spec/storage.md, section 5, step 8): it
// deletes a half-built delivery and its files, voids an open delivery whose waiting files are missing
// or damaged, writes the manifest when it is missing or out of date, and deletes batch files and
// temporary files nothing lists.
func (s *Session) repairOutbox(ctx context.Context, now time.Time) (RepairOutcome, error) {
	var out RepairOutcome
	recipient, paired, err := s.pairedRecipient(ctx)
	if err != nil || !paired {
		return out, err
	}
	d, live, err := outbox.Live(ctx, s.db, recipient)
	if err != nil {
		return out, err
	}
	changed := false
	if live && d.State == outbox.Building {
		// Only a crash leaves one: the vault builds one delivery at a time and opens it before it ends.
		if err := outbox.Discard(ctx, s.db, d.ID); err != nil {
			return out, err
		}
		out.Discarded = true
	}
	if live && d.State == outbox.Open {
		intact, err := s.waitingFilesIntact(ctx, recipient, d)
		if err != nil {
			return out, err
		}
		if !intact {
			if err := s.voidDamaged(ctx, d, now); err != nil {
				return out, err
			}
			out.Voided, changed = true, true
		}
	}
	key, err := state.ReadSigningKey(ctx, s.db.DB)
	if err != nil {
		return out, err
	}
	defer wire.Wipe(key)
	if changed || !s.manifestCurrent(ctx, recipient, key) {
		if err := outbox.WriteManifest(ctx, s.db, s.root, s.gate.ConnectorID, recipient, key); err != nil &&
			!errors.Is(err, outbox.ErrNoManifest) && !errors.Is(err, outbox.ErrNotPaired) {
			return out, err
		}
	}
	if err := removeStaleTemps(s.root.OutboxDir(recipient), now); err != nil {
		return out, err
	}
	return out, s.removeUnlistedBatches(ctx, recipient)
}

// staleTemp is how old a temporary file in an outbox must be before the vault deletes it. Front
// stores statements through temporary files while the vault opens, so a young one may be in use.
const staleTemp = time.Hour

// removeStaleTemps deletes the temporary files a crash left in an outbox directory.
func removeStaleTemps(dir string, now time.Time) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !durable.IsTemp(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil || now.Sub(info.ModTime()) < staleTemp {
			continue
		}
		if err := durable.Remove("outbox", filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// voidDamaged voids an open delivery and raises the manifest's version, in one transaction.
func (s *Session) voidDamaged(ctx context.Context, d outbox.Delivery, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := outbox.MarkVoid(ctx, tx, d.ID, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE pairing_outbox SET manifest_version = manifest_version + 1
        WHERE recipient_id = ?`, d.Recipient.Bytes()); err != nil {
		return fmt.Errorf("vault: raise the manifest version: %w", err)
	}
	if err := durable.Point("repair.commit"); err != nil {
		return err
	}
	return tx.Commit()
}

// waitingFilesIntact reports whether every batch of the delivery not yet acknowledged has its file,
// of the recorded size and SHA-256.
func (s *Session) waitingFilesIntact(ctx context.Context, recipient wire.UUID, d outbox.Delivery) (bool, error) {
	batches, err := outbox.Batches(ctx, s.db, d.ID)
	if err != nil {
		return false, err
	}
	for _, b := range batches {
		if !b.AckedAt.IsZero() {
			continue
		}
		ok, err := fileMatches(s.root.BatchPath(recipient, b.ExportID), b.Size, b.SHA256)
		if err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

func fileMatches(path string, size int64, sum [32]byte) (bool, error) {
	f, err := os.Open(path) //nolint:gosec // a path inside the outbox, built from a stored export id
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, size+1))
	if err != nil {
		return false, err
	}
	return n == size && [32]byte(h.Sum(nil)) == sum, nil
}

// manifestCurrent reports whether the manifest on disk is the one the database makes.
func (s *Session) manifestCurrent(ctx context.Context, recipient wire.UUID, key ed25519.PrivateKey) bool {
	m, err := outbox.Manifest(ctx, s.db, s.gate.ConnectorID, recipient)
	if err != nil {
		return true // nothing to write: no manifest yet, or no outbox row
	}
	have, err := readCapped(s.root.ManifestPath(recipient), wire.MaxSignedDocument)
	return err == nil && string(have) == string(m.Signed(key))
}
