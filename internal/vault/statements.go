package vault

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/outbox"
	protooutbox "github.com/ierdnaikme/ledgernode-bridge/internal/proto/outbox"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// storedFile is one stored statement as read from the outbox directory.
type storedFile struct {
	exportID wire.UUID
	reject   bool
	bytes    []byte
	// statement is nil when the file does not verify or its body breaks its rules.
	statement *protooutbox.Statement
}

// StatementsOutcome is what applying the stored statements did, in counts.
type StatementsOutcome struct {
	// Applied counts acknowledgements applied now; Settled those already applied before.
	Applied, Settled int
	// Unusable counts stored files that did not verify, or were for another delivery or batch.
	Unusable int
	// Waiting counts acknowledgements kept because a batch before them is not acknowledged.
	Waiting int
}

// applyStatements applies the pairing's stored acknowledgements (spec/outbox.md, section 8;
// storage.md, section 5, step 7). Each is checked again with the phone's signing key in the
// database. All are applied in one transaction, and then, in this order: the commit, the manifest
// written from the database, the stored statements deleted, the batch files no longer listed
// deleted. Applying a statement twice changes nothing, so a crash between any two steps is repaired
// by the next open doing them again.
func (s *Session) applyStatements(ctx context.Context, now time.Time) (StatementsOutcome, error) {
	var out StatementsOutcome
	var recipient wire.UUID
	var signingKey, recipientBytes []byte
	err := s.db.QueryRowContext(ctx, `SELECT recipient_id, signing_key FROM pairing WHERE singleton = 1`).
		Scan(&recipientBytes, &signingKey)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, fmt.Errorf("vault: read the pairing: %w", err)
	}
	recipient = wire.UUID(recipientBytes)
	files, err := s.readStored(recipient, signingKey)
	if err != nil {
		return out, err
	}

	d, live, err := outbox.Live(ctx, s.db, recipient)
	if err != nil {
		return out, err
	}
	var batches []outbox.Batch
	if live && d.State == outbox.Open {
		if batches, err = outbox.Batches(ctx, s.db, d.ID); err != nil {
			return out, err
		}
	}
	byExport := map[wire.UUID]outbox.Batch{}
	for _, b := range batches {
		byExport[b.ExportID] = b
	}

	// Decide each acknowledgement: apply it, it is settled, or it cannot count.
	var apply []int
	drop := map[string]bool{}
	for _, f := range files {
		if f.reject {
			continue // rejects are applied by their own step
		}
		path := s.root.StatementPath(recipient, f.exportID, false)
		b, listed := byExport[f.exportID]
		switch {
		case f.statement == nil:
			out.Unusable++
			drop[path] = true
		case !listed:
			// Not in the open delivery: applied before, or of a delivery that ended.
			out.Settled++
			drop[path] = true
		case f.statement.DeliveryID != d.ID || int(f.statement.Number) != b.Number: //nolint:gosec // at most 256
			out.Unusable++
			drop[path] = true
		case !b.AckedAt.IsZero():
			out.Settled++
			drop[path] = true
		default:
			apply = append(apply, b.Number)
		}
	}
	slices.Sort(apply)
	applied := 0
	if len(apply) > 0 {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return out, err
		}
		defer func() { _ = tx.Rollback() }()
		for _, n := range apply {
			err := outbox.Acknowledge(ctx, tx, d.ID, n, now)
			if errors.Is(err, outbox.ErrTransition) {
				// A batch before it has no acknowledgement: keep it for when that one comes.
				break
			}
			if err != nil {
				return out, fmt.Errorf("vault: apply an acknowledgement: %w", err)
			}
			applied++
			drop[s.root.StatementPath(recipient, batches[n-1].ExportID, false)] = true
		}
		out.Applied, out.Waiting = applied, len(apply)-applied
		if applied > 0 {
			if _, err := tx.ExecContext(ctx, `UPDATE pairing_outbox SET manifest_version = manifest_version + 1
                WHERE recipient_id = ?`, recipient.Bytes()); err != nil {
				return out, fmt.Errorf("vault: raise the manifest version: %w", err)
			}
		}
		if err := durable.Point("statements.commit"); err != nil {
			return out, err
		}
		if err := tx.Commit(); err != nil {
			return out, err
		}
	}

	// The manifest, then the statements, then the batch files: in another order front refuses good
	// acknowledgements for a while, or the manifest lists files that are gone.
	key, err := state.ReadSigningKey(ctx, s.db.DB)
	if err != nil {
		return out, err
	}
	// A pairing without its first manifest, or without an outbox row yet, has no manifest to write.
	if err := outbox.WriteManifest(ctx, s.db, s.root, s.gate.ConnectorID, recipient, key); err != nil &&
		!errors.Is(err, outbox.ErrNoManifest) && !errors.Is(err, outbox.ErrNotPaired) {
		return out, err
	}
	for _, f := range files {
		path := s.root.StatementPath(recipient, f.exportID, f.reject)
		if drop[path] {
			if err := removeIfUnchanged(path, f.bytes); err != nil {
				return out, err
			}
		}
	}
	return out, s.removeUnlistedBatches(ctx, recipient)
}

// readStored reads and checks every stored statement in the pairing's outbox directory.
func (s *Session) readStored(recipient wire.UUID, signingKey []byte) ([]storedFile, error) {
	entries, err := os.ReadDir(s.root.OutboxDir(recipient))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var files []storedFile
	for _, e := range entries {
		exportID, reject, ok := vaultfs.ParseStatementName(e.Name())
		if !ok || !e.Type().IsRegular() {
			continue
		}
		raw, err := readCapped(s.root.StatementPath(recipient, exportID, reject), protooutbox.MaxStoredStatement)
		if err != nil {
			return nil, err
		}
		st, err := protooutbox.OpenStored(signingKey, s.gate.ConnectorID, recipient, exportID, reject, raw)
		if err != nil {
			st = nil
		}
		files = append(files, storedFile{exportID: exportID, reject: reject, bytes: raw, statement: st})
	}
	return files, nil
}

// readCapped reads a file of at most limit bytes; a longer one is read only to limit+1 bytes, which
// no check accepts.
func readCapped(path string, limit int) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // a path inside the outbox, built from a checked name
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, int64(limit)+1))
}

// removeIfUnchanged deletes a stored statement unless front has written another in its place since
// it was read.
func removeIfUnchanged(path string, read []byte) error {
	now, err := readCapped(path, protooutbox.MaxStoredStatement)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(now, read) {
		return nil
	}
	return durable.Remove("statement", path)
}

// removeUnlistedBatches deletes every batch file the open delivery does not list as waiting.
func (s *Session) removeUnlistedBatches(ctx context.Context, recipient wire.UUID) error {
	waiting := map[wire.UUID]bool{}
	d, live, err := outbox.Live(ctx, s.db, recipient)
	if err != nil {
		return err
	}
	if live && d.State == outbox.Open {
		batches, err := outbox.Batches(ctx, s.db, d.ID)
		if err != nil {
			return err
		}
		for _, b := range batches {
			if b.AckedAt.IsZero() {
				waiting[b.ExportID] = true
			}
		}
	}
	if live && d.State == outbox.Building {
		// A build in progress, or one a crash left: the outbox repair decides about its files.
		return nil
	}
	entries, err := os.ReadDir(s.root.OutboxDir(recipient))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		id, ok := vaultfs.ParseBatchName(e.Name())
		if !ok || waiting[id] {
			continue
		}
		if err := durable.Remove("batch", s.root.BatchPath(recipient, id)); err != nil {
			return err
		}
	}
	return nil
}
