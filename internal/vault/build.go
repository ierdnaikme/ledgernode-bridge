package vault

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
	"github.com/ierdnaikme/ledgernode-bridge/internal/outbox"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// BuildOutcome is what a build did.
type BuildOutcome struct {
	// Built reports that a delivery was opened; Delivery is its id.
	Built    bool
	Delivery wire.UUID
	// Cut is the cut's counts. LeftOut rows are recorded even when nothing was built.
	Cut outbox.CutResult
}

// Build makes the pairing's next delivery (spec/outbox.md, sections 1 to 3; storage.md, section 3):
// the batch files, each sealed to the phone and signed with the bank-data key and written durably;
// then one transaction that opens the delivery and raises the manifest's version; then the signed
// manifest, made from the database alone. While builds are paused, or after a restored copy was
// found, nothing is built. A pairing with
// no new rows to send gets no delivery, and
// its manifest and version stay as they were. When the cut left rows out, the gate is written again
// so that it says so.
func (s *Session) Build(ctx context.Context, recipient wire.UUID, bridgeVersion string, now time.Time) (BuildOutcome, error) {
	var out BuildOutcome
	bankKey, err := state.ReadSigningKey(ctx, s.db.DB)
	if err != nil {
		return out, err
	}
	defer wire.Wipe(bankKey)
	var recipientKey []byte
	if err := s.db.QueryRowContext(ctx, `SELECT recipient_key FROM pairing WHERE recipient_id = ?`,
		recipient.Bytes()).Scan(&recipientKey); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return out, outbox.ErrNotPaired
		}
		return out, fmt.Errorf("vault: read the phone's recipient key: %w", err)
	}

	var paused int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM builds_paused`).Scan(&paused); err != nil {
		return out, fmt.Errorf("vault: read whether builds are paused: %w", err)
	}
	if paused > 0 || s.restoredCopy {
		// A reject named nothing usable, and nothing is built until a version changes; or the outbox is
		// newer than this database.
		return out, nil
	}
	d, err := outbox.Begin(ctx, s.db, recipient, now)
	if errors.Is(err, outbox.ErrNoNewRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if err := outbox.MakeDir(s.root, recipient); err != nil {
		return out, s.dropBuild(ctx, d, nil, err)
	}
	var batches []outbox.Batch
	created := uint64(now.Unix())                       //nolint:gosec // the clock of a running Bridge, never before 1970.
	expires := uint64(now.Add(outbox.VoidAfter).Unix()) //nolint:gosec // as above.
	out.Cut, err = outbox.Cut(ctx, s.db, d, outbox.CutOptions{Now: now, BridgeVersion: bridgeVersion},
		func(b outbox.CutBatch) error {
			file, err := envelope.Seal(rand.Reader, recipientKey, bankKey, envelope.Metadata{
				ConnectorID: s.gate.ConnectorID, ExportID: b.ExportID, CreatedAt: created, ExpiresAt: expires,
			}, b.Payload)
			if err != nil {
				return err
			}
			b.Size, b.SHA256 = int64(len(file)), sha256.Sum256(file)
			batches = append(batches, b.Batch)
			return durable.WriteFile("batch", s.root.BatchPath(recipient, b.ExportID), file, vaultfs.FileMode)
		})
	if err != nil {
		err = s.dropBuild(ctx, d, batches, err)
		if errors.Is(err, outbox.ErrNoNewRows) {
			return out, s.gateAfterCut(ctx, out.Cut)
		}
		return out, err
	}

	if err := s.openDelivery(ctx, d, batches); err != nil {
		// The transaction is over, so the pool's one connection is free for the undoing.
		return out, s.dropBuild(ctx, d, batches, err)
	}
	out.Built, out.Delivery = true, d.ID
	// From here the delivery is open; a crash before the manifest is written is repaired at the next
	// open, which writes the manifest from the database.
	if err := outbox.WriteManifest(ctx, s.db, s.root, s.gate.ConnectorID, recipient, bankKey); err != nil {
		return out, err
	}
	// The first delivery after an upgrade ends keeping the previous generation (spec/storage.md, section 7).
	if err := s.endKeep(); err != nil {
		return out, err
	}
	return out, s.gateAfterCut(ctx, out.Cut)
}

// openDelivery opens the delivery with its batches and raises the manifest's version, in one
// transaction.
func (s *Session) openDelivery(ctx context.Context, d outbox.Delivery, batches []outbox.Batch) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := outbox.MarkOpen(ctx, tx, d.ID, batches); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE pairing_outbox SET manifest_version = manifest_version + 1
        WHERE recipient_id = ?`, d.Recipient.Bytes()); err != nil {
		return fmt.Errorf("vault: raise the manifest version: %w", err)
	}
	if err := durable.Point("delivery.commit"); err != nil {
		return err
	}
	return tx.Commit()
}

// dropBuild undoes a build that failed before its delivery opened: the batch files written, then
// the building delivery. It returns the cause, joined with any error of the undoing; a crash leaves
// both for the next open to delete.
func (s *Session) dropBuild(ctx context.Context, d outbox.Delivery, batches []outbox.Batch, cause error) error {
	if durable.IsCrash(cause) {
		return cause
	}
	return errors.Join(cause,
		outbox.RemoveBatchFiles(s.root, d.Recipient, batches),
		outbox.Discard(context.WithoutCancel(ctx), s.db, d.ID))
}

// gateAfterCut writes the gate again when the cut left rows out, so that it says rows are left out.
func (s *Session) gateAfterCut(ctx context.Context, cut outbox.CutResult) error {
	if cut.LeftOut == 0 {
		return nil
	}
	return s.repairGate(ctx)
}
