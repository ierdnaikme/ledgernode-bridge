package vault

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// applyMarkers puts every revoke marker into the database in one transaction (spec/storage.md,
// section 4): the pairing, its token and its device slot go, the pairing is recorded as revoked, its
// open delivery ends void (a building one is deleted), and a rotation is owed. It returns every pairing with a marker, so the caller
// deletes their outboxes after the commit. A marker for a pairing the database doesn't hold changes
// nothing in it.
func (s *Session) applyMarkers(ctx context.Context, now time.Time) ([]wire.UUID, error) {
	if !markers.HasDir(s.root, s.gate.ConnectorID) {
		// A copy restored without its /identity: front serves no phone, and nothing is revoked here.
		return nil, nil
	}
	ids, err := markers.List(s.root, s.gate.ConnectorID)
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	for _, id := range ids {
		if _, err := revokeInTx(ctx, tx, id, now); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return ids, nil
}

// revokeInTx ends one pairing inside a transaction: the pairing, its token and its device slot go,
// the pairing is recorded as revoked, its open delivery ends void (a building one, which a killed
// build left, has no batches and is deleted), its outbox row goes, and a rotation is owed. It reports
// whether the database held the pairing or its slot; if not, it changes nothing.
func revokeInTx(ctx context.Context, tx *sql.Tx, id wire.UUID, now time.Time) (bool, error) {
	r := id.Bytes()
	at := now.Unix()
	res, err := tx.ExecContext(ctx, `DELETE FROM pairing WHERE recipient_id = ?`, r)
	if err != nil {
		return false, fmt.Errorf("vault: remove a revoked pairing: %w", err)
	}
	gone, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	slots, err := tx.ExecContext(ctx, `DELETE FROM slots WHERE kind = 'device' AND recipient_id = ?`, r)
	if err != nil {
		return false, fmt.Errorf("vault: remove a revoked slot: %w", err)
	}
	slotsGone, err := slots.RowsAffected()
	if err != nil {
		return false, err
	}
	if gone == 0 && slotsGone == 0 {
		return false, nil
	}
	for _, q := range []string{
		`INSERT OR IGNORE INTO revoked_pairings(recipient_id, revoked_at) VALUES (?, ?)`,
		`UPDATE deliveries SET state = 'void', ended_at = max(created_at, ?2)
         WHERE recipient_id = ?1 AND state = 'open'`,
	} {
		if _, err := tx.ExecContext(ctx, q, r, at); err != nil {
			return false, fmt.Errorf("vault: record a revoked pairing: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM deliveries WHERE recipient_id = ? AND state = 'building'`, r); err != nil {
		return false, fmt.Errorf("vault: remove a revoked pairing's building delivery: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM pairing_outbox WHERE recipient_id = ?`, r); err != nil {
		return false, fmt.Errorf("vault: remove a revoked pairing's outbox: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE vault_state SET rotation_owed = 1 WHERE singleton = 1`); err != nil {
		return false, fmt.Errorf("vault: owe a rotation: %w", err)
	}
	return true, nil
}

// repairGate rebuilds the gate from the database and writes it when it differs from the one on disk. A
// slot the gate lists but the database doesn't store is dropped; if that is the slot that opened the
// vault, the open is refused.
func (s *Session) repairGate(ctx context.Context) error {
	g, err := gateFromDB(ctx, s.db)
	if err != nil {
		return err
	}
	if g.ConnectorID != s.gate.ConnectorID || g.Epoch != s.gate.Epoch {
		return fmt.Errorf("%w: installation or epoch", ErrMismatch)
	}
	stored := false
	for _, slot := range g.Slots {
		stored = stored || slot.ID == s.opener
	}
	if !stored {
		return ErrRevoked
	}
	want, err := g.Encode()
	if err != nil {
		return err
	}
	have, err := s.gate.Encode()
	if err != nil || !bytes.Equal(want, have) {
		if err := gate.Publish(s.root, s.pointer.Current, g); err != nil {
			return err
		}
	}
	s.gate = g
	return nil
}
