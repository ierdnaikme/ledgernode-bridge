package vault

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/sqlcipher"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

var (
	// ErrReopen reports a rotation that failed after the pointer moved: the session is gone, and the
	// process must open the vault anew.
	ErrReopen = errors.New("vault: the pointer moved; open the vault again")
	// ErrRotationOwed reports a rotation that could not finish and is now owed.
	ErrRotationOwed = errors.New("vault: a rotation is owed")
)

// RotationSlack is the room a rotation asks for on top of twice the database (spec/storage.md,
// section 3).
const RotationSlack = 8 << 20

// Test hook: room on disk.
var freeBytes = durable.FreeBytes

// BeforeRotate runs first in every rotation: it stops a running sync and drops every unlock challenge,
// since a challenge names the epoch that is about to end. The vault process sets it; ctx is the
// rotation's, so that a sync whose own open runs an owed rotation is not the one stopped.
var BeforeRotate = func(context.Context) {}

// Change is what a rotation changes besides the root: nothing (an owed rotation), a new passphrase,
// a new or replaced recovery slot, or no recovery slot. A new recovery code is shown by the caller
// before the rotation, since it exists only once the pointer flips.
type Change struct {
	Passphrase     []byte
	RecoveryKey    []byte // 32 bytes: make or replace the recovery slot
	RemoveRecovery bool
}

// Rotate makes a new random root and a new epoch (spec/storage.md, section 3). When it can't finish,
// the rotation is owed: the database and the gate say so, and every open tries again. When the pointer
// moved before the error, the session is closed and ErrReopen is returned.
func (s *Session) Rotate(ctx context.Context, change Change, now time.Time) error {
	BeforeRotate(ctx)
	old := s.pointer
	err := s.rotate(ctx, change, now)
	if err == nil {
		return nil
	}
	if durable.IsCrash(err) {
		s.lock.release()
		return err
	}
	// The pointer decides, not the error.
	p, perr := s.root.ReadPointer()
	if perr != nil || p.Current != old.Current {
		s.abandon()
		return errors.Join(ErrReopen, err, perr)
	}
	if oerr := s.oweRotation(ctx); oerr != nil {
		return errors.Join(err, oerr)
	}
	return errors.Join(ErrRotationOwed, err)
}

// abandon drops the session without writing anything, as a crash would.
func (s *Session) abandon() {
	if s.db != nil {
		_ = s.db.Close()
		s.db = nil
	}
	wire.Wipe(s.rootKey)
	s.lock.release()
}

// oweRotation records an owed rotation in the database and the gate, and removes a half-made
// generation.
func (s *Session) oweRotation(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE vault_state SET rotation_owed = 1 WHERE singleton = 1`); err != nil {
		return err
	}
	if err := s.repairGate(ctx); err != nil {
		return err
	}
	return removeLeftovers(s.root, s.pointer)
}

func (s *Session) rotate(ctx context.Context, change Change, now time.Time) error {
	if change.Passphrase != nil {
		if err := unlock.CheckChosenPassphrase(string(change.Passphrase)); err != nil {
			return err
		}
	}
	if change.RecoveryKey != nil && (change.RemoveRecovery || len(change.RecoveryKey) != unlock.RootSize || wire.IsZero(change.RecoveryKey)) {
		return unlock.ErrSlotInput
	}
	if err := s.checkRoom(RotationSlack); err != nil {
		return err
	}
	connectorID := s.ConnectorID()
	epoch := s.Epoch() + 1
	newRoot := make([]byte, unlock.RootSize)
	if _, err := rand.Read(newRoot); err != nil {
		return err
	}
	keepRoot := false
	defer func() {
		if !keepRoot {
			wire.Wipe(newRoot)
		}
	}()

	// New slots, made before anything is written.
	var added []*newSlot
	if change.Passphrase != nil {
		pass, err := makePassphraseSlot(connectorID, change.Passphrase)
		if err != nil {
			return err
		}
		added = append(added, pass)
	}
	if change.RecoveryKey != nil {
		id := wire.NewUUID()
		slot, err := unlock.DeriveSlot(change.RecoveryKey, connectorID, unlock.KindRecovery, id)
		if err != nil {
			return err
		}
		slot.Wipe()
		added = append(added, &newSlot{kind: unlock.KindRecovery, id: id, public: slot.Public})
	}
	drop := map[unlock.Kind]bool{}
	for _, a := range added {
		drop[a.kind] = true
	}
	if change.RemoveRecovery {
		drop[unlock.KindRecovery] = true
	}

	gen := vaultfs.NewGeneration()
	if err := durable.Mkdir("generation", s.root.GenerationDir(gen), vaultfs.DirMode); err != nil {
		return err
	}
	if err := durable.Point("rotate.dir"); err != nil {
		return err
	}
	key := unlock.StorageKey(newRoot, connectorID, epoch)
	if err := s.exportInto(ctx, gen, key, epoch, newRoot, drop, added, now); err != nil {
		wire.Wipe(key[:])
		return err
	}
	if err := durable.Point("rotate.exported"); err != nil {
		wire.Wipe(key[:])
		return err
	}
	db, err := sqlcipher.Open(ctx, s.root.DatabasePath(gen), key)
	wire.Wipe(key[:])
	if err != nil {
		return err
	}
	g, err := s.checkNew(ctx, db, epoch)
	if err == nil {
		err = gate.Publish(s.root, gen, g)
	}
	if err == nil {
		err = s.root.WriteChecksums(gen)
	}
	if err != nil {
		_ = db.Close()
		return err
	}
	if err := s.root.WritePointer(vaultfs.Pointer{Current: gen}); err != nil {
		// Whether the flip happened is the pointer's to say; the caller reads it.
		_ = db.Close()
		return err
	}
	oldDB, old := s.db, s.pointer
	wire.Wipe(s.rootKey)
	s.db, s.pointer, s.gate, s.rootKey = db, vaultfs.Pointer{Current: gen}, g, newRoot
	keepRoot = true
	if err := oldDB.Close(); err != nil {
		return err
	}
	for _, o := range []vaultfs.Generation{old.Current, old.Keep} {
		if o == "" {
			continue
		}
		if err := durable.RemoveAll("generation", s.root.GenerationDir(o)); err != nil {
			return err
		}
	}
	// The vault stays open and writes to the new generation now.
	return durable.Remove("checksums", s.root.ChecksumsPath(gen))
}

// checkRoom asks the file system for twice the database plus extra bytes.
func (s *Session) checkRoom(extra uint64) error {
	info, err := os.Stat(s.root.DatabasePath(s.pointer.Current))
	if err != nil {
		return err
	}
	need := 2*uint64(info.Size()) + extra //nolint:gosec // a file size is not negative
	free, err := freeBytes(s.root.VaultDir())
	if err != nil {
		return err
	}
	if free < need {
		return durable.ErrNoRoom
	}
	return nil
}

type newSlot struct {
	kind   unlock.Kind
	id     wire.UUID
	public []byte
	argon  unlock.Argon2 // passphrase slots only
}

func makePassphraseSlot(connectorID wire.UUID, passphrase []byte) (*newSlot, error) {
	salt := make([]byte, unlock.SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	argon := newArgon2(salt)
	credential, err := passphraseCredential(passphrase, argon)
	if err != nil {
		return nil, err
	}
	id := wire.NewUUID()
	slot, err := unlock.DeriveSlot(credential, connectorID, unlock.KindPassphrase, id)
	wire.Wipe(credential)
	if err != nil {
		return nil, err
	}
	slot.Wipe()
	return &newSlot{kind: unlock.KindPassphrase, id: id, public: slot.Public, argon: argon}, nil
}

// exportInto copies the database into the new generation under the new key, then, inside the copy,
// raises the epoch, clears the owed rotation, drops the slots of the kinds in drop, puts in the added
// slots and wraps the new root for every slot.
func (s *Session) exportInto(ctx context.Context, gen vaultfs.Generation, key [32]byte, epoch uint64,
	newRoot []byte, drop map[unlock.Kind]bool, added []*newSlot, now time.Time) (returned error) {
	const schema = "rotated"
	if err := s.db.AttachEncrypted(ctx, schema, s.root.DatabasePath(gen), key); err != nil {
		return err
	}
	defer func() {
		if err := s.db.Detach(ctx, schema); returned == nil {
			returned = err
		}
	}()
	if err := s.db.Export(ctx, schema, "main"); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE rotated.installation SET storage_key_epoch = ?`, epoch); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE rotated.vault_state SET rotation_owed = 0`); err != nil {
		return err
	}
	for kind := range drop {
		if _, err := tx.ExecContext(ctx, `DELETE FROM rotated.slots WHERE kind = ?`, string(kind)); err != nil {
			return err
		}
	}
	for _, a := range added {
		// The wrapper is written below with the others.
		var memory, passes, threads, salt any
		if a.kind == unlock.KindPassphrase {
			memory, passes, threads, salt = a.argon.MemoryKiB, a.argon.Passes, a.argon.Parallelism, a.argon.Salt
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO rotated.slots(slot_id, kind, public_key, wrapper_enc,
            wrapper_ct, argon2_memory_kib, argon2_passes, argon2_parallelism, argon2_salt, created_at)
            VALUES (?, ?, ?, zeroblob(65), zeroblob(48), ?, ?, ?, ?, ?)`,
			a.id.Bytes(), string(a.kind), a.public, memory, passes, threads, salt, now.Unix()); err != nil {
			return err
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT slot_id, kind, recipient_id, public_key FROM rotated.slots`)
	if err != nil {
		return err
	}
	type wrap struct {
		id, recipient wire.UUID
		kind          unlock.Kind
		public        []byte
	}
	var all []wrap
	for rows.Next() {
		var id, recipient []byte
		var w wrap
		var kind string
		if err := rows.Scan(&id, &kind, &recipient, &w.public); err != nil {
			_ = rows.Close()
			return err
		}
		copy(w.id[:], id)
		copy(w.recipient[:], recipient)
		w.kind = unlock.Kind(kind)
		all = append(all, w)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	connectorID := s.ConnectorID()
	for _, w := range all {
		wrapper, err := unlock.Wrap(rand.Reader, newRoot, w.public, unlock.WrapperAAD(connectorID, w.recipient, w.kind, w.id, epoch))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE rotated.slots SET wrapper_enc = ?, wrapper_ct = ? WHERE slot_id = ?`,
			wrapper.Enc, wrapper.CT, w.id.Bytes()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// checkNew checks the new database before the flip: its schema, installation and epoch, and the gate
// it describes.
func (s *Session) checkNew(ctx context.Context, db *sqlcipher.Database, epoch uint64) (*gate.Gate, error) {
	if err := sqlcipher.CheckIntegrity(ctx, db.DB); err != nil {
		return nil, err
	}
	in, err := readInstallation(ctx, db.DB)
	if err != nil {
		return nil, err
	}
	if in.ConnectorID != s.ConnectorID() || in.Epoch != epoch {
		return nil, fmt.Errorf("%w: the new generation", ErrMismatch)
	}
	g, err := gateFromDB(ctx, db)
	if err != nil {
		return nil, err
	}
	if g.RotationOwed {
		return nil, fmt.Errorf("%w: the new generation still owes a rotation", ErrMismatch)
	}
	return g, nil
}

// RotationOwedOnDisk reads the three signs of an owed rotation that need no key (spec/storage.md,
// section 3): the gate says so, a marker exists for the pairing the gate lists, or a generation other
// than the current and the kept one still has its database.
func RotationOwedOnDisk(root vaultfs.Root) (bool, error) {
	g, p, err := gate.Current(root)
	if err != nil {
		return false, err
	}
	if g.RotationOwed {
		return true, nil
	}
	if g.Pairing != nil && markers.HasDir(root, g.ConnectorID) {
		ids, err := markers.List(root, g.ConnectorID)
		if err != nil {
			return false, err
		}
		for _, id := range ids {
			if id == g.Pairing.RecipientID {
				return true, nil
			}
		}
	}
	gens, err := root.Generations()
	if err != nil {
		return false, err
	}
	for _, gen := range gens {
		if gen == p.Current || gen == p.Keep {
			continue
		}
		if _, err := os.Stat(root.DatabasePath(gen)); err == nil {
			return true, nil
		}
	}
	return false, nil
}
