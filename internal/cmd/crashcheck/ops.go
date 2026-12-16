package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/pair"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/sqlcipher"
	vaultstate "github.com/ierdnaikme/ledgernode-bridge/internal/state"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// batchRecord is one prepared batch, saved for the later verify step.
type batchRecord struct {
	ExportID     string
	Number       int
	LastRevision int64
}

// state is what prepare leaves for the later steps: every secret, old and new, and the gate as it was
// before the operation.
type state struct {
	Passphrase     string
	NewPassphrase  string
	Recovery       []byte
	NewRecovery    []byte
	Recipient      string
	Device         []byte
	OldGate        []byte
	BankPublic     []byte
	PhoneSigning   []byte
	PhoneRecipient []byte
	Account        string
	Delivery       string
	Batches        []batchRecord
	// The phone a pairing adds: its public keys and installation, and its request body.
	NewSigning      []byte
	NewRecipientKey []byte
	NewInstallation string
	NewBody         []byte
	// Before is the generation an upgrade must keep: the current one before an upgrading operation,
	// or the one already kept when the upgrade came before it.
	Before string
}

type harness struct {
	dir  string
	root vaultfs.Root
	now  time.Time
	st   state
}

func (h *harness) save() error {
	b, err := json.Marshal(h.st)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(h.dir, stateFile), b, 0o600)
}

func (h *harness) load() error {
	b, err := os.ReadFile(filepath.Join(h.dir, stateFile)) //nolint:gosec // the harness's own work directory
	if err != nil {
		return err
	}
	return json.Unmarshal(b, &h.st)
}

type operation struct {
	// recovery and paired say what prepare makes besides the vault.
	recovery, paired bool
	// upgrade runs prepare before an upgrade and every later step after it (see upgrade.go).
	upgrade bool
	// keep says what the pointer's keep may name after the next open.
	keep keepRule
	// setup runs at the end of prepare, after setup and pairing.
	setup func(ctx context.Context, h *harness) error
	run   func(ctx context.Context, h *harness) error
	// beforeOpen runs in verify before the recovery open, to check what front answers after a crash.
	beforeOpen func(ctx context.Context, h *harness) error
	// check runs after the generic checks, with the passphrase that opens now.
	check func(ctx context.Context, h *harness, current *gate.Gate, pass string) error
}

func (o operation) prepare(ctx context.Context, h *harness) error {
	h.st = state{Passphrase: "old passphrase for the harness", NewPassphrase: "new passphrase for the harness"}
	if _, err := vault.Setup(ctx, h.root, []byte(h.st.Passphrase), h.now); err != nil {
		return err
	}
	if o.recovery || o.paired {
		s, err := vault.Open(ctx, h.root, vault.Passphrase([]byte(h.st.Passphrase)), h.now)
		if err != nil {
			return err
		}
		if o.recovery {
			h.st.Recovery = randomBytes(32)
			if err := s.Rotate(ctx, vault.Change{RecoveryKey: h.st.Recovery}, h.now); err != nil {
				return err
			}
		}
		if o.paired {
			if err := h.pair(ctx, s); err != nil {
				return err
			}
		}
		if err := s.Close(); err != nil {
			return err
		}
		// The next open writes the gate from the database.
		if s, err = vault.Open(ctx, h.root, vault.Passphrase([]byte(h.st.Passphrase)), h.now); err != nil {
			return err
		}
		if err := s.Close(); err != nil {
			return err
		}
	}
	if o.setup != nil {
		if err := o.setup(ctx, h); err != nil {
			return err
		}
	}
	h.st.NewRecovery = randomBytes(32)
	p, err := h.root.ReadPointer()
	if err != nil {
		return err
	}
	h.st.Before = string(p.Current)
	if p.Keep != "" {
		h.st.Before = string(p.Keep)
	}
	h.st.OldGate, err = os.ReadFile(h.root.GatePath(p.Current))
	return err
}

// pair stores a pairing and its device slot the way a pairing does, with the root unwrapped by the
// passphrase from the gate.
func (h *harness) pair(ctx context.Context, s *vault.Session) error {
	g, err := gate.ReadFile(h.root, s.Generation())
	if err != nil {
		return err
	}
	rootKey, err := unwrap(g, vault.Passphrase([]byte(h.st.Passphrase)))
	if err != nil {
		return err
	}
	defer wire.Wipe(rootKey)
	recipient, slotID := wire.NewUUID(), wire.NewUUID()
	h.st.Recipient, h.st.Device = recipient.String(), randomBytes(32)
	slot, err := unlock.DeriveSlot(h.st.Device, g.ConnectorID, unlock.KindDevice, slotID)
	if err != nil {
		return err
	}
	slot.Wipe()
	w, err := unlock.Wrap(rand.Reader, rootKey, slot.Public, unlock.WrapperAAD(g.ConnectorID, recipient, unlock.KindDevice, slotID, g.Epoch))
	if err != nil {
		return err
	}
	signing, signingPriv := wire.DeriveP256(randomBytes(32))
	recipientKey, recipientPriv := wire.DeriveP256(randomBytes(32))
	h.st.PhoneSigning, h.st.PhoneRecipient = signingPriv, recipientPriv
	bankKey, err := vaultstate.ReadSigningKey(ctx, s.DB().DB)
	if err != nil {
		return err
	}
	h.st.BankPublic = bankKey.Public().(ed25519.PublicKey)
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO slots(slot_id, kind, recipient_id, public_key, wrapper_enc,
        wrapper_ct, created_at) VALUES (?, 'device', ?, ?, ?, ?, 0)`,
		slotID.Bytes(), recipient.Bytes(), slot.Public, w.Enc, w.CT); err != nil {
		return err
	}
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO pairing(singleton, recipient_id, slot_id, installation_id,
        token_sha256, signing_key, recipient_key, recipient_key_id, paired_at) VALUES (1, ?, ?, ?, ?, ?, ?, ?, 0)`,
		recipient.Bytes(), slotID.Bytes(), wire.NewUUID().Bytes(), randomBytes(32), signing, recipientKey, randomBytes(32)); err != nil {
		return err
	}
	_, err = s.DB().ExecContext(ctx, `INSERT INTO pairing_outbox(recipient_id, watermark, manifest_version)
        VALUES (?, 0, 0)`, recipient.Bytes())
	return err
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func (h *harness) recipient() wire.UUID {
	id, _ := wire.ParseUUID(h.st.Recipient)
	return id
}

func (h *harness) device() vault.Credential {
	return vault.Credential{Kind: unlock.KindDevice, Secret: h.st.Device, RecipientID: h.recipient()}
}

func recoveryCred(key []byte) vault.Credential {
	return vault.Credential{Kind: unlock.KindRecovery, Secret: []byte(unlock.RecoveryText(key))}
}

// openRotateClose opens with a credential, rotates with a change, and closes.
func openRotateClose(ctx context.Context, h *harness, cred vault.Credential, change vault.Change) error {
	s, err := vault.Open(ctx, h.root, cred, h.now)
	if err != nil {
		return err
	}
	if err := s.Rotate(ctx, change, h.now); err != nil {
		if durable.IsCrash(err) || errors.Is(err, vault.ErrReopen) {
			return err
		}
		_ = s.Close()
		return err
	}
	return s.Close()
}

var operations = map[string]operation{
	"open-close": {
		run: func(ctx context.Context, h *harness) error {
			s, err := vault.Open(ctx, h.root, vault.Passphrase([]byte(h.st.Passphrase)), h.now)
			if err != nil {
				return err
			}
			if _, err := s.DB().ExecContext(ctx, `INSERT OR REPLACE INTO settings(key, value, updated_at)
                VALUES ('crashcheck', 'x', 0)`); err != nil {
				return err
			}
			return s.Close()
		},
	},
	"marker": {
		paired: true,
		run: func(_ context.Context, h *harness) error {
			g, err := oldGate(h)
			if err != nil {
				return err
			}
			return markers.Write(h.root, g.ConnectorID, h.recipient())
		},
		check: checkRevoked,
	},
	"revoke": {
		paired: true,
		run: func(ctx context.Context, h *harness) error {
			g, err := oldGate(h)
			if err != nil {
				return err
			}
			if err := markers.Write(h.root, g.ConnectorID, h.recipient()); err != nil {
				return err
			}
			s, err := vault.Open(ctx, h.root, vault.Passphrase([]byte(h.st.Passphrase)), h.now)
			if err != nil {
				return err
			}
			if err := s.RotateError(); err != nil {
				_ = s.Close()
				return err
			}
			return s.Close()
		},
		check: checkRevoked,
	},
	"change-passphrase": {
		run: func(ctx context.Context, h *harness) error {
			return openRotateClose(ctx, h, vault.Passphrase([]byte(h.st.Passphrase)),
				vault.Change{Passphrase: []byte(h.st.NewPassphrase)})
		},
		check: checkPassphraseChange,
	},
	"reset-with-recovery": {
		recovery: true,
		run: func(ctx context.Context, h *harness) error {
			return openRotateClose(ctx, h, recoveryCred(h.st.Recovery), vault.Change{Passphrase: []byte(h.st.NewPassphrase)})
		},
		check: checkPassphraseChange,
	},
	"replace-recovery": {
		recovery: true,
		run: func(ctx context.Context, h *harness) error {
			return openRotateClose(ctx, h, vault.Passphrase([]byte(h.st.Passphrase)), vault.Change{RecoveryKey: h.st.NewRecovery})
		},
		check: func(ctx context.Context, h *harness, current *gate.Gate, _ string) error {
			newOpens := opensVault(ctx, h, recoveryCred(h.st.NewRecovery))
			oldOpens := opensVault(ctx, h, recoveryCred(h.st.Recovery))
			if newOpens == oldOpens {
				return fmt.Errorf("old code opens: %v, new code opens: %v; want exactly one", oldOpens, newOpens)
			}
			if newOpens {
				return h.oldSecretOpensNothing(current, recoveryCred(h.st.Recovery))
			}
			return nil
		},
	},
	"pair": {
		paired: true,
		setup: func(_ context.Context, h *harness) error {
			h.st.NewSigning, _ = wire.DeriveP256(randomBytes(32))
			h.st.NewRecipientKey, _ = wire.DeriveP256(randomBytes(32))
			h.st.NewInstallation = wire.NewUUID().String()
			h.st.NewBody = []byte(`{"stands for":"the checked pairing request"}`)
			return nil
		},
		run: func(ctx context.Context, h *harness) error {
			s, err := vault.Open(ctx, h.root, vault.Passphrase([]byte(h.st.Passphrase)), h.now)
			if err != nil {
				return err
			}
			phone := pair.Phone{InstallationID: h.st.NewInstallation, RecipientKey: wire.B64(h.st.NewRecipientKey),
				SigningKey: wire.B64(h.st.NewSigning)}
			p, err := s.Pair(ctx, phone, h.st.NewBody, h.now)
			if err != nil {
				if !durable.IsCrash(err) {
					_ = s.Close()
				}
				return err
			}
			if err := s.Close(); err != nil {
				return err
			}
			return p.RotateError
		},
		check: checkPaired,
	},
	"remove-recovery": {
		recovery: true,
		run: func(ctx context.Context, h *harness) error {
			return openRotateClose(ctx, h, vault.Passphrase([]byte(h.st.Passphrase)), vault.Change{RemoveRecovery: true})
		},
		check: func(ctx context.Context, h *harness, current *gate.Gate, _ string) error {
			if opensVault(ctx, h, recoveryCred(h.st.Recovery)) {
				if current.SlotOf(unlock.KindRecovery) == nil {
					return errors.New("the code opens, but the gate lists no recovery slot")
				}
				return nil
			}
			return h.oldSecretOpensNothing(current, recoveryCred(h.st.Recovery))
		},
	},
}

func oldGate(h *harness) (*gate.Gate, error) { return gate.Decode(h.st.OldGate) }

// checkRevoked: with a marker, the pairing is gone from the gate and the phone's secret with the old
// gate opens nothing current; without one, the phone is still paired.
func checkRevoked(ctx context.Context, h *harness, current *gate.Gate, _ string) error {
	marked := false
	ids, err := markers.List(h.root, current.ConnectorID)
	if err != nil {
		return err
	}
	for _, id := range ids {
		marked = marked || id == h.recipient()
	}
	if marked != markers.Refused(h.root, current.ConnectorID, h.recipient()) {
		return errors.New("front and the marker list disagree")
	}
	if !marked {
		if current.Pairing == nil || !opensVault(ctx, h, h.device()) {
			return errors.New("no marker, but the phone is no longer paired")
		}
		return nil
	}
	if current.Pairing != nil {
		return errors.New("a marker, but the gate still lists the pairing")
	}
	if opensVault(ctx, h, h.device()) {
		return errors.New("a revoked phone opens the vault")
	}
	return h.oldSecretOpensNothing(current, h.device())
}

// checkPaired: a pairing either never stored the new phone, or stored it and shut the old one out.
// The old phone is paired, or shut out with its marker (a crash between the marker and the
// transaction leaves no phone paired), or replaced by the new phone; never both paired.
func checkPaired(ctx context.Context, h *harness, current *gate.Gate, pass string) error {
	if current.Pairing == nil || current.Pairing.RecipientID == h.recipient() {
		return checkRevoked(ctx, h, current, pass)
	}
	// The new phone is paired: the old one has its marker and opens nothing current.
	if !markers.Refused(h.root, current.ConnectorID, h.recipient()) {
		return errors.New("the new phone is paired, but the old one has no marker")
	}
	if opensVault(ctx, h, h.device()) {
		return errors.New("the replaced phone opens the vault")
	}
	if err := h.oldSecretOpensNothing(current, h.device()); err != nil {
		return err
	}
	if !bytes.Equal(current.Pairing.SigningKey, h.st.NewSigning) {
		return errors.New("the gate lists a pairing that is neither the old phone nor the new one")
	}
	devices := 0
	for _, slot := range current.Slots {
		if slot.Kind == unlock.KindDevice {
			devices++
			if slot.RecipientID != current.Pairing.RecipientID {
				return errors.New("a device slot of another phone stays beside the new pairing")
			}
		}
	}
	if devices != 1 {
		return fmt.Errorf("%d device slots beside the new pairing", devices)
	}
	if _, err := os.Stat(h.root.OutboxDir(h.recipient())); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("the old phone's outbox stays: %w", err)
	}
	return nil
}

func checkPassphraseChange(_ context.Context, h *harness, current *gate.Gate, pass string) error {
	if pass == h.st.NewPassphrase {
		return h.oldSecretOpensNothing(current, vault.Passphrase([]byte(h.st.Passphrase)))
	}
	return nil
}

// verify opens what the operation left with whichever passphrase opens it, and checks it.
func (h *harness) verify(ctx context.Context, op operation) error {
	if op.beforeOpen != nil {
		if err := op.beforeOpen(ctx, h); err != nil {
			return fmt.Errorf("before open: %w", err)
		}
	}
	var pass string
	for _, p := range []string{h.st.Passphrase, h.st.NewPassphrase} {
		s, err := vault.Open(ctx, h.root, vault.Passphrase([]byte(p)), h.now)
		if errors.Is(err, vault.ErrWrongCredential) {
			continue
		}
		if err != nil {
			return fmt.Errorf("open: %w", err)
		}
		if pass != "" {
			_ = s.Close()
			return errors.New("both the old and the new passphrase open the vault")
		}
		pass = p
		rerr := s.RotateError()
		if err := s.Close(); err != nil {
			return fmt.Errorf("close: %w", err)
		}
		if rerr != nil {
			return fmt.Errorf("the open could not finish the owed rotation: %w", rerr)
		}
	}
	if pass == "" {
		return errors.New("no passphrase opens the vault")
	}
	// A second open finds a closed vault.
	s, err := vault.Open(ctx, h.root, vault.Passphrase([]byte(pass)), h.now)
	if err != nil {
		return fmt.Errorf("second open: %w", err)
	}
	if err := s.Close(); err != nil {
		return err
	}

	p, err := h.root.ReadPointer()
	if err != nil {
		return err
	}
	gens, err := h.root.Generations()
	if err != nil {
		return err
	}
	if err := checkGenerations(op.keep, h.st.Before, p, gens); err != nil {
		return err
	}
	for _, d := range []string{h.root.VaultDir(), h.root.Identity, h.root.GenerationDir(p.Current)} {
		entries, err := os.ReadDir(d)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if durable.IsTemp(e.Name()) {
				return fmt.Errorf("a temporary file stays: %s", filepath.Join(filepath.Base(d), e.Name()))
			}
		}
	}
	owed, err := vault.RotationOwedOnDisk(h.root)
	if err != nil {
		return err
	}
	if owed {
		return errors.New("a rotation is owed after the open")
	}
	current, err := gate.ReadFile(h.root, p.Current)
	if err != nil {
		return err
	}
	if op.check != nil {
		if err := op.check(ctx, h, current, pass); err != nil {
			return err
		}
	}
	if p.Keep != "" {
		return h.rollBackToKept(ctx, pass, p.Keep)
	}
	return nil
}

func opensVault(ctx context.Context, h *harness, cred vault.Credential) bool {
	s, err := vault.Open(ctx, h.root, cred, h.now)
	if err != nil {
		return false
	}
	return s.Close() == nil
}

// oldSecretOpensNothing checks that a secret, with the gate as it was before the operation, opens
// nothing current: if it gives a root at all, that root's storage key doesn't open the current
// database.
func (h *harness) oldSecretOpensNothing(current *gate.Gate, cred vault.Credential) error {
	old, err := oldGate(h)
	if err != nil {
		return err
	}
	if old.Epoch == current.Epoch {
		return fmt.Errorf("the change is done but the epoch is still %d", old.Epoch)
	}
	rootKey, err := unwrap(old, cred)
	if err != nil {
		return fmt.Errorf("control: the old secret no longer opens the old gate: %w", err)
	}
	defer wire.Wipe(rootKey)
	p, err := h.root.ReadPointer()
	if err != nil {
		return err
	}
	for _, epoch := range []uint64{old.Epoch, current.Epoch} {
		key := unlock.StorageKey(rootKey, current.ConnectorID, epoch)
		db, err := sqlcipher.Open(context.Background(), h.root.DatabasePath(p.Current), key)
		wire.Wipe(key[:])
		if err == nil {
			_ = db.Close()
			return fmt.Errorf("an old secret with the old gate opens the current database (epoch %d)", epoch)
		}
		if !errors.Is(err, sqlcipher.ErrNotEncrypted) {
			return err
		}
	}
	return nil
}

// unwrap opens a gate's root with a credential, using only the protocol's primitives.
func unwrap(g *gate.Gate, cred vault.Credential) ([]byte, error) {
	for _, slot := range g.Slots {
		if slot.Kind != cred.Kind || (cred.Kind == unlock.KindDevice && slot.RecipientID != cred.RecipientID) {
			continue
		}
		var raw []byte
		var err error
		switch cred.Kind {
		case unlock.KindPassphrase:
			raw, err = unlock.PassphraseCredential(cred.Secret, *slot.Argon2)
		case unlock.KindRecovery:
			raw, err = unlock.ParseRecovery(string(cred.Secret))
		default:
			raw = append([]byte(nil), cred.Secret...)
		}
		if err != nil {
			return nil, err
		}
		ks, err := unlock.DeriveSlot(raw, g.ConnectorID, slot.Kind, slot.ID)
		wire.Wipe(raw)
		if err != nil {
			return nil, err
		}
		root, err := ks.OpenRoot(slot.Wrapper, unlock.WrapperAAD(g.ConnectorID, slot.RecipientID, slot.Kind, slot.ID, g.Epoch))
		ks.Wipe()
		return root, err
	}
	return nil, errors.New("the gate lists no slot for this credential")
}
