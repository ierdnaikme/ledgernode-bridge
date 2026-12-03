// Package vault creates the vault and runs every open of it (spec/storage.md, sections 3, 5 and 7).
//
// The vault is one generation directory under /data/vault holding the SQLCipher database, the gate and
// the checksum file; the pointer names the current one. Only this package writes the gate.
package vault

import (
	"context"
	"crypto/ed25519"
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
	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

var (
	// ErrExists refuses a setup where a vault already is.
	ErrExists = errors.New("vault: a vault exists already")
	// ErrWrongCredential refuses a credential that opens no slot. It says nothing about why.
	ErrWrongCredential = errors.New("vault: the credential opens nothing")
	// ErrMismatch reports a database that disagrees with its gate in a way no repair may fix.
	ErrMismatch = errors.New("vault: the database and the gate disagree")
	// ErrRevoked refuses a device credential whose pairing is revoked, or a slot the database no longer
	// stores.
	ErrRevoked = errors.New("vault: the slot is revoked")
	// ErrNeedsMigration reports a database whose schema is older than this program's.
	ErrNeedsMigration = errors.New("vault: the database needs a migration")
)

// FirstEpoch is the storage-key epoch of a new vault.
const FirstEpoch = 1

// Test hooks: the Argon2id cost of a new passphrase slot, and the Argon2id run itself.
var (
	newArgon2            = unlock.NewArgon2
	passphraseCredential = unlock.PassphraseCredential
)

// Credential is what one opener presents.
type Credential struct {
	Kind unlock.Kind
	// Secret is the passphrase, the recovery code as typed, or a device's 32-byte credential.
	Secret []byte
	// RecipientID names the device slot; only for KindDevice.
	RecipientID wire.UUID
	// Derived says that Secret is a passphrase's Argon2id output already (PreparePassphrase), so an
	// open doesn't run Argon2id again.
	Derived bool
}

// Passphrase makes a passphrase credential.
func Passphrase(p []byte) Credential { return Credential{Kind: unlock.KindPassphrase, Secret: p} }

// Setup creates the vault: a new installation with one passphrase slot. It refuses to run where a
// pointer exists. The pointer is written last, so a setup cut short leaves no vault and can run again.
func Setup(ctx context.Context, root vaultfs.Root, passphrase []byte, now time.Time) (wire.UUID, error) {
	if root.HasVault() {
		return wire.UUID{}, ErrExists
	}
	if err := unlock.CheckChosenPassphrase(string(passphrase)); err != nil {
		return wire.UUID{}, err
	}
	if err := root.MakeDirs(); err != nil {
		return wire.UUID{}, err
	}
	// No pointer: every generation and temporary file here is what an earlier setup left.
	if err := removeLeftovers(root, vaultfs.Pointer{}); err != nil {
		return wire.UUID{}, err
	}
	if _, err := LoadBridgeKey(root); err != nil {
		return wire.UUID{}, err
	}

	connectorID := wire.NewUUID()
	gen := vaultfs.NewGeneration()
	if err := durable.Mkdir("generation", root.GenerationDir(gen), vaultfs.DirMode); err != nil {
		return wire.UUID{}, err
	}

	salt := make([]byte, unlock.SaltSize)
	rootKey := make([]byte, unlock.RootSize)
	if _, err := rand.Read(salt); err != nil {
		return wire.UUID{}, err
	}
	if _, err := rand.Read(rootKey); err != nil {
		return wire.UUID{}, err
	}
	defer wire.Wipe(rootKey)

	argon := newArgon2(salt)
	credential, err := passphraseCredential(passphrase, argon)
	if err != nil {
		return wire.UUID{}, err
	}
	slotID := wire.NewUUID()
	slot, err := unlock.DeriveSlot(credential, connectorID, unlock.KindPassphrase, slotID)
	wire.Wipe(credential)
	if err != nil {
		return wire.UUID{}, err
	}
	slot.Wipe()
	wrapper, err := unlock.Wrap(rand.Reader, rootKey, slot.Public,
		unlock.WrapperAAD(connectorID, wire.UUID{}, unlock.KindPassphrase, slotID, FirstEpoch))
	if err != nil {
		return wire.UUID{}, err
	}

	_, bankKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return wire.UUID{}, err
	}
	defer wire.Wipe(bankKey)

	key := unlock.StorageKey(rootKey, connectorID, FirstEpoch)
	db, err := sqlcipher.Open(ctx, root.DatabasePath(gen), key)
	wire.Wipe(key[:])
	if err != nil {
		return wire.UUID{}, err
	}
	g, err := func() (*gate.Gate, error) {
		if err := state.Migrate(ctx, db.DB, now); err != nil {
			return nil, err
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return nil, err
		}
		defer func() { _ = tx.Rollback() }()
		at := now.Unix()
		if _, err := tx.ExecContext(ctx, `INSERT INTO installation(singleton, connector_id, storage_key_epoch, created_at)
            VALUES (1, ?, ?, ?)`, connectorID.Bytes(), FirstEpoch, at); err != nil {
			return nil, fmt.Errorf("vault: store the installation: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO slots(slot_id, kind, public_key, wrapper_enc, wrapper_ct,
            argon2_memory_kib, argon2_passes, argon2_parallelism, argon2_salt, created_at)
            VALUES (?, 'passphrase', ?, ?, ?, ?, ?, ?, ?, ?)`, slotID.Bytes(), slot.Public, wrapper.Enc, wrapper.CT,
			argon.MemoryKiB, argon.Passes, argon.Parallelism, argon.Salt, at); err != nil {
			return nil, fmt.Errorf("vault: store the passphrase slot: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO private_keys(name, private_key, public_key, created_at)
            VALUES ('bank_data', ?, ?, ?)`, bankKey.Seed(), []byte(bankKey.Public().(ed25519.PublicKey)), at); err != nil {
			return nil, fmt.Errorf("vault: store the bank-data key: %w", err)
		}
		// Balances are on in a new installation; the admin page's settings turn them off.
		if _, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value, updated_at) VALUES (?, '1', ?)`,
			state.IncludeBalancesKey, at); err != nil {
			return nil, fmt.Errorf("vault: store the balances setting: %w", err)
		}
		g, err := gateFromDB(ctx, tx)
		if err != nil {
			return nil, err
		}
		return g, tx.Commit()
	}()
	if cerr := db.Close(); err == nil && cerr != nil {
		err = cerr
	}
	if err != nil {
		return wire.UUID{}, err
	}
	if err := gate.Publish(root, gen, g); err != nil {
		return wire.UUID{}, err
	}
	if err := root.WriteChecksums(gen); err != nil {
		return wire.UUID{}, err
	}
	if err := markers.MakeDir(root, connectorID, nil); err != nil {
		return wire.UUID{}, err
	}
	if err := root.WritePointer(vaultfs.Pointer{Current: gen}); err != nil {
		return wire.UUID{}, err
	}
	return connectorID, nil
}

// removeLeftovers deletes every generation that is neither current nor kept, and the temporary files a
// crash left beside the pointer, in the generations and in /identity. It needs no key.
func removeLeftovers(root vaultfs.Root, p vaultfs.Pointer) error {
	gens, err := root.Generations()
	if err != nil {
		return fmt.Errorf("vault: list the generations: %w", err)
	}
	for _, g := range gens {
		if g == p.Current || g == p.Keep {
			continue
		}
		if err := durable.RemoveAll("generation", root.GenerationDir(g)); err != nil {
			return err
		}
	}
	dirs := []string{root.VaultDir(), root.Identity}
	for _, g := range []vaultfs.Generation{p.Current, p.Keep} {
		if g != "" {
			dirs = append(dirs, root.GenerationDir(g))
		}
	}
	for _, d := range dirs {
		if _, err := durable.RemoveTemps("leftovers", d); err != nil {
			return err
		}
	}
	return nil
}

// Session is an open vault. Close it to write the checksum file.
type Session struct {
	root    vaultfs.Root
	pointer vaultfs.Pointer
	db      *sqlcipher.Database
	rootKey []byte
	gate    *gate.Gate
	opener  wire.UUID // the slot the credential opened
	lock    *vaultLock

	rotateErr    error
	restoredCopy bool
}

// Open runs the steps of every open (spec/storage.md, section 5) up to the repaired gate: it removes
// what a crash left, refuses a torn copy, opens the root with the credential, sets the open marks, opens
// the database with the storage key, applies the revoke markers to the database, and repairs the gate
// from it. The database must agree with the gate on the installation, the epoch and the passphrase
// slot's Argon2id parameters. A device credential whose pairing has a marker opens nothing.
func Open(ctx context.Context, root vaultfs.Root, cred Credential, now time.Time) (*Session, error) {
	return openLocked(ctx, ctx, root, cred, now)
}

// OpenWithin is Open that waits at most wait for the vault's lock, and then fails with ErrBusy: an
// admin page doesn't wait out a running sync.
func OpenWithin(ctx context.Context, wait time.Duration, root vaultfs.Root, cred Credential, now time.Time) (*Session, error) {
	lockCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	return openLocked(ctx, lockCtx, root, cred, now)
}

func openLocked(ctx, lockCtx context.Context, root vaultfs.Root, cred Credential, now time.Time) (*Session, error) {
	if !root.HasVault() {
		return nil, vaultfs.ErrNoVault
	}
	lock, err := acquireLock(lockCtx, root)
	if err != nil {
		return nil, err
	}
	p, err := root.ReadPointer()
	if err != nil {
		lock.release()
		return nil, err
	}
	if err := removeLeftovers(root, p); err != nil {
		lock.release()
		return nil, err
	}
	// The gate's reader refuses Argon2id parameters out of bounds before any of them is used.
	g, err := gate.ReadFile(root, p.Current)
	if err != nil {
		lock.release()
		return nil, err
	}
	if err := checkTorn(root, p.Current, g.ConnectorID); err != nil {
		lock.release()
		return nil, err
	}
	if cred.Kind == unlock.KindDevice && markers.Refused(root, g.ConnectorID, cred.RecipientID) {
		lock.release()
		return nil, ErrRevoked
	}
	rootKey, slotID, err := openRoot(g, cred)
	if err != nil {
		lock.release()
		return nil, err
	}
	// The marks go down before the database is opened: opening it may change its files.
	if err := writeMarks(root, p.Current, g.ConnectorID); err != nil {
		wire.Wipe(rootKey)
		lock.release()
		return nil, err
	}
	s := &Session{root: root, pointer: p, rootKey: rootKey, gate: g, opener: slotID, lock: lock}
	if err := s.openDatabase(ctx, now); err != nil {
		wire.Wipe(rootKey)
		lock.release()
		return nil, err
	}
	if err := s.settle(ctx, now); err != nil {
		// Left as a crash leaves it: the marks stay, and the next open starts again.
		s.abandon()
		return nil, err
	}
	if s.gate.RotationOwed {
		// A rotation that can't finish stays owed and doesn't stop the open; the session says why.
		if err := s.Rotate(ctx, Change{}, now); err != nil {
			if durable.IsCrash(err) || errors.Is(err, ErrReopen) {
				s.abandon()
				return nil, err
			}
			s.rotateErr = err
		}
	}
	return s, nil
}

// RotateError is why the rotation this open owed could not finish, or nil.
func (s *Session) RotateError() error { return s.rotateErr }

// settle runs steps 4 to 8 of every open (spec/storage.md, section 5): it applies the markers to the
// database and deletes the revoked pairings' outboxes, repairs the gate, compares the manifest with
// the database, applies the stored statements, and repairs the outbox. Markers go into the database
// before the gate is written. When the outbox is newer than the database it stops after the
// comparison.
func (s *Session) settle(ctx context.Context, now time.Time) error {
	revoked, err := s.applyMarkers(ctx, now)
	if err != nil {
		return err
	}
	for _, id := range revoked {
		if err := durable.RemoveAll("outbox", s.root.OutboxDir(id)); err != nil {
			return err
		}
	}
	if err := s.repairGate(ctx); err != nil {
		return err
	}
	if err := s.checkRestoredCopy(ctx); err != nil {
		return err
	}
	if s.restoredCopy {
		// Nothing from the outbox is applied, and the repair would write the manifest again.
		return nil
	}
	if _, err = s.applyStatements(ctx, now); err != nil {
		return err
	}
	_, err = s.repairOutbox(ctx, now)
	return err
}

// openRoot unwraps the root with the slot the credential is for, and names that slot.
func openRoot(g *gate.Gate, cred Credential) ([]byte, wire.UUID, error) {
	var slot *gate.Slot
	for i := range g.Slots {
		s := &g.Slots[i]
		if s.Kind == cred.Kind && (cred.Kind != unlock.KindDevice || s.RecipientID == cred.RecipientID) {
			slot = s
			break
		}
	}
	if slot == nil {
		return nil, wire.UUID{}, ErrWrongCredential
	}
	var raw []byte
	var err error
	switch cred.Kind {
	case unlock.KindPassphrase:
		if cred.Derived {
			raw = append([]byte(nil), cred.Secret...)
			break
		}
		raw, err = passphraseCredential(cred.Secret, *slot.Argon2)
	case unlock.KindRecovery:
		raw, err = unlock.ParseRecovery(string(cred.Secret))
	case unlock.KindDevice:
		raw = append([]byte(nil), cred.Secret...)
	default:
		return nil, wire.UUID{}, ErrWrongCredential
	}
	if err != nil {
		return nil, wire.UUID{}, err
	}
	defer wire.Wipe(raw)
	s, err := unlock.DeriveSlot(raw, g.ConnectorID, slot.Kind, slot.ID)
	if err != nil {
		return nil, wire.UUID{}, ErrWrongCredential
	}
	defer s.Wipe()
	rootKey, err := s.OpenRoot(slot.Wrapper, unlock.WrapperAAD(g.ConnectorID, slot.RecipientID, slot.Kind, slot.ID, g.Epoch))
	if err != nil {
		return nil, wire.UUID{}, ErrWrongCredential
	}
	return rootKey, slot.ID, nil
}

func (s *Session) openDatabase(ctx context.Context, now time.Time) error {
	key := deriveStorageKey(s.rootKey, s.gate)
	defer wire.Wipe(key[:])
	db, err := sqlcipher.Open(ctx, s.root.DatabasePath(s.pointer.Current), key)
	if err != nil {
		return err
	}
	err = s.checkDatabase(ctx, db)
	if errors.Is(err, ErrNeedsMigration) {
		migrated, merr := s.migrateToNewGeneration(ctx, db, key, now)
		if merr != nil {
			_ = db.Close()
			return merr
		}
		s.db = migrated
		return nil
	}
	if err != nil {
		_ = db.Close()
		return err
	}
	s.db = db
	return nil
}

func (s *Session) checkDatabase(ctx context.Context, db *sqlcipher.Database) error {
	v, err := state.Version(ctx, db.DB)
	if err != nil {
		return err
	}
	if v < state.Latest() {
		return ErrNeedsMigration
	}
	in, err := readInstallation(ctx, db.DB)
	if err != nil {
		return err
	}
	if in.ConnectorID != s.gate.ConnectorID || in.Epoch != s.gate.Epoch {
		return fmt.Errorf("%w: installation or epoch", ErrMismatch)
	}
	stored, err := passphraseArgon2(ctx, db.DB)
	if err != nil {
		return err
	}
	listed := s.gate.SlotOf(unlock.KindPassphrase)
	if listed == nil || !listed.Argon2.Equal(stored) {
		return fmt.Errorf("%w: Argon2id parameters", ErrMismatch)
	}
	return nil
}

func deriveStorageKey(rootKey []byte, g *gate.Gate) [32]byte {
	return unlock.StorageKey(rootKey, g.ConnectorID, g.Epoch)
}

// ConnectorID is the installation's id.
func (s *Session) ConnectorID() wire.UUID { return s.gate.ConnectorID }

// Epoch is the storage-key epoch in use.
func (s *Session) Epoch() uint64 { return s.gate.Epoch }

// Generation is the generation this session opened.
func (s *Session) Generation() vaultfs.Generation { return s.pointer.Current }

// DB is the open database.
func (s *Session) DB() *sqlcipher.Database { return s.db }

// Close closes the database, forgets the root, writes the checksum file and removes the open marks.
func (s *Session) Close() error {
	defer s.lock.release()
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	wire.Wipe(s.rootKey)
	if err != nil {
		return err
	}
	if err := s.root.WriteChecksums(s.pointer.Current); err != nil {
		return err
	}
	return removeMarks(s.root, s.gate.ConnectorID)
}

// LoadBridgeKey reads /identity/bridge.key, or makes it when it is missing.
func LoadBridgeKey(root vaultfs.Root) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(root.BridgeKeyPath())
	if err == nil {
		return decodeBridgeKey(b)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("vault: read the bridge key: %w", err)
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	defer wire.Wipe(seed)
	enc, err := wire.Marshal(wire.Object{"format": bridgeKeyFormat, "seed": wire.B64(seed)})
	if err != nil {
		return nil, err
	}
	if err := durable.WriteFile("bridge-key", root.BridgeKeyPath(), enc, vaultfs.FileMode); err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

const bridgeKeyFormat = 1

// ErrBridgeKeyInvalid reports a damaged bridge key file.
var ErrBridgeKeyInvalid = errors.New("vault: the bridge key file is not valid")

func decodeBridgeKey(b []byte) (ed25519.PrivateKey, error) {
	o, err := wire.Parse(b, 256)
	if err != nil || !o.Exact("format", "seed") {
		return nil, ErrBridgeKeyInvalid
	}
	f, ok := o.Int("format")
	s, okS := o.Str("seed")
	if !ok || f != bridgeKeyFormat || !okS {
		return nil, ErrBridgeKeyInvalid
	}
	seed, err := wire.UnB64(s, ed25519.SeedSize)
	if err != nil {
		return nil, ErrBridgeKeyInvalid
	}
	defer wire.Wipe(seed)
	return ed25519.NewKeyFromSeed(seed), nil
}

// PreparePassphrase runs Argon2id for the passphrase slot the current gate lists and checks that the
// result opens the root. It returns a credential that opens the passphrase slot later without running
// Argon2id again, for as long as the passphrase isn't changed; a rotation keeps the slot. It opens no
// database and keeps nothing else. The caller wipes the credential's Secret.
func PreparePassphrase(root vaultfs.Root, passphrase []byte) (Credential, error) {
	g, _, err := gate.Current(root)
	if err != nil {
		return Credential{}, err
	}
	slot := g.SlotOf(unlock.KindPassphrase)
	if slot == nil {
		return Credential{}, ErrWrongCredential
	}
	raw, err := passphraseCredential(passphrase, *slot.Argon2)
	if err != nil {
		return Credential{}, err
	}
	cred := Credential{Kind: unlock.KindPassphrase, Secret: raw, Derived: true}
	rootKey, _, err := openRoot(g, cred)
	if err != nil {
		wire.Wipe(raw)
		return Credential{}, err
	}
	wire.Wipe(rootKey)
	return cred, nil
}

// CheckDevice is step 3 of a sync's admission (spec/unlock.md, section 8): it derives the device slot
// from the credential and opens the root wrapper the gate lists for the recipient. It opens no
// database and keeps nothing: the root is wiped before it returns.
func CheckDevice(g *gate.Gate, recipient wire.UUID, credential []byte) error {
	rootKey, _, err := openRoot(g, Credential{Kind: unlock.KindDevice, Secret: credential, RecipientID: recipient})
	if err != nil {
		return err
	}
	wire.Wipe(rootKey)
	return nil
}
