package vault

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// installation is the database's singleton row.
type installation struct {
	ConnectorID wire.UUID
	Epoch       uint64
}

func readInstallation(ctx context.Context, db *sql.DB) (installation, error) {
	var id []byte
	var epoch int64
	err := db.QueryRowContext(ctx,
		`SELECT connector_id, storage_key_epoch FROM installation WHERE singleton = 1`).Scan(&id, &epoch)
	if err != nil {
		return installation{}, fmt.Errorf("vault: read the installation: %w", err)
	}
	if len(id) != 16 || epoch < 0 {
		return installation{}, errors.New("vault: the installation row is not valid")
	}
	var in installation
	copy(in.ConnectorID[:], id)
	in.Epoch = uint64(epoch) //nolint:gosec // checked non-negative above
	return in, nil
}

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// gateFromDB builds the gate the database describes. The database wins over the gate on disk, so this
// is what the vault process writes.
func gateFromDB(ctx context.Context, db queryer) (*gate.Gate, error) {
	g := &gate.Gate{}
	var id []byte
	var epoch int64
	var owed int
	if err := db.QueryRowContext(ctx, `SELECT i.connector_id, i.storage_key_epoch, v.rotation_owed
        FROM installation i, vault_state v WHERE i.singleton = 1 AND v.singleton = 1`).Scan(&id, &epoch, &owed); err != nil {
		return nil, fmt.Errorf("vault: read the installation: %w", err)
	}
	if epoch < 0 {
		return nil, errors.New("vault: the installation row is not valid")
	}
	copy(g.ConnectorID[:], id)
	g.Epoch, g.RotationOwed = uint64(epoch), owed == 1 //nolint:gosec // checked non-negative above

	rows, err := db.QueryContext(ctx, `SELECT slot_id, kind, recipient_id, public_key, wrapper_enc, wrapper_ct,
        argon2_memory_kib, argon2_passes, argon2_parallelism, argon2_salt FROM slots ORDER BY kind, slot_id`)
	if err != nil {
		return nil, fmt.Errorf("vault: read the slots: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var s gate.Slot
		var slotID, recipient, salt []byte
		var kind string
		var memory, passes, threads sql.NullInt64
		if err := rows.Scan(&slotID, &kind, &recipient, &s.PublicKey, &s.Wrapper.Enc, &s.Wrapper.CT,
			&memory, &passes, &threads, &salt); err != nil {
			return nil, fmt.Errorf("vault: read a slot: %w", err)
		}
		s.Kind = unlock.Kind(kind)
		copy(s.ID[:], slotID)
		copy(s.RecipientID[:], recipient)
		if s.Kind == unlock.KindPassphrase {
			a, err := argonOf(memory, passes, threads, salt)
			if err != nil {
				return nil, err
			}
			s.Argon2 = &a
		}
		g.Slots = append(g.Slots, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("vault: read the slots: %w", err)
	}

	var p gate.Pairing
	var recipient []byte
	err = db.QueryRowContext(ctx, `SELECT recipient_id, token_sha256, signing_key, recipient_key_id
        FROM pairing WHERE singleton = 1`).Scan(&recipient, &p.TokenSHA256, &p.SigningKey, &p.RecipientKeyID)
	switch {
	case err == nil:
		copy(p.RecipientID[:], recipient)
		g.Pairing = &p
	case !errors.Is(err, sql.ErrNoRows):
		return nil, fmt.Errorf("vault: read the pairing: %w", err)
	}

	var paused, leftOut int
	if err := db.QueryRowContext(ctx, `SELECT
        (SELECT count(*) FROM builds_paused),
        (SELECT count(*) FROM left_out_accounts) + (SELECT count(*) FROM left_out_rows)`).Scan(&paused, &leftOut); err != nil {
		return nil, fmt.Errorf("vault: read the outbox state: %w", err)
	}
	g.BuildsPaused, g.RowsLeftOut = paused > 0, leftOut > 0

	if err := g.Check(); err != nil {
		return nil, fmt.Errorf("vault: the database describes no valid gate: %w", err)
	}
	return g, nil
}

func argonOf(memory, passes, threads sql.NullInt64, salt []byte) (unlock.Argon2, error) {
	if !memory.Valid || !passes.Valid || !threads.Valid ||
		memory.Int64 < 0 || memory.Int64 > 1<<32-1 || passes.Int64 < 0 || passes.Int64 > 1<<32-1 ||
		threads.Int64 < 0 || threads.Int64 > 255 {
		return unlock.Argon2{}, unlock.ErrArgon2Bounds
	}
	a := unlock.Argon2{MemoryKiB: uint32(memory.Int64), Passes: uint32(passes.Int64),
		Parallelism: uint8(threads.Int64), Salt: salt}
	if !a.InBounds() {
		return unlock.Argon2{}, unlock.ErrArgon2Bounds
	}
	return a, nil
}

// passphraseArgon2 reads the stored passphrase slot's parameters.
func passphraseArgon2(ctx context.Context, db *sql.DB) (unlock.Argon2, error) {
	var memory, passes, threads sql.NullInt64
	var salt []byte
	if err := db.QueryRowContext(ctx, `SELECT argon2_memory_kib, argon2_passes, argon2_parallelism, argon2_salt
        FROM slots WHERE kind = 'passphrase'`).Scan(&memory, &passes, &threads, &salt); err != nil {
		return unlock.Argon2{}, fmt.Errorf("vault: read the passphrase slot: %w", err)
	}
	return argonOf(memory, passes, threads, salt)
}
