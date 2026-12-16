package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/pair"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Paired is what a pairing leaves for its answer and for the owner's terminal.
type Paired struct {
	Answer      []byte    // the signed pairing answer (spec/pairing.md, section 6)
	RecipientID wire.UUID // the new pairing
	Replaced    int       // how many earlier pairings it ended
	Epoch       uint64    // the epoch the answer carries
	// RotateError is why the new root could not be made; the rotation is owed then, and the answer
	// carries the epoch before it.
	RotateError error
}

// Pair stores a new pairing for a phone that passed the pairing request's checks, ends every earlier
// one and makes a new root (spec/pairing.md, section 9), in this order:
//
//  1. a revoke marker for every pairing the database or the gate lists; a missing markers'
//     directory is made with those markers in it;
//  2. in one transaction, the new pairing, its device slot and its outbox row, the earlier pairings
//     ended, and a rotation owed; then the gate, with rotation_owed;
//  3. the earlier pairings' outboxes deleted;
//  4. the new root;
//  5. the signed answer.
//
// A crash before step 2 leaves no new pairing; after it, the next open finishes the rotation. After an
// error the session may be gone: the caller closes it and ignores that close's error. body is the
// exact request body.
func (s *Session) Pair(ctx context.Context, phone pair.Phone, body []byte, now time.Time) (Paired, error) {
	recipientKey, signingKey := phone.RecipientKeyBytes(), phone.SigningKeyBytes()
	installation, err := wire.ParseUUID(phone.InstallationID)
	if len(recipientKey) != 65 || len(signingKey) != 65 || err != nil {
		return Paired{}, errors.New("vault: pair a phone whose request was not checked")
	}
	bridgeKey, err := LoadBridgeKey(s.root)
	if err != nil {
		return Paired{}, err
	}
	defer wire.Wipe(bridgeKey)
	bankKey, err := state.ReadSigningKey(ctx, s.db.DB)
	if err != nil {
		return Paired{}, err
	}
	bankPublic := bankKey.Public().(ed25519.PublicKey)
	wire.Wipe(bankKey)
	connectorID := s.gate.ConnectorID

	// Everything new is made before anything is written.
	p := Paired{RecipientID: wire.NewUUID()}
	slotID := wire.NewUUID()
	credential, token := make([]byte, 32), make([]byte, 32)
	defer wire.Wipe(credential)
	defer wire.Wipe(token)
	for _, b := range [][]byte{credential, token} {
		if _, err := rand.Read(b); err != nil {
			return Paired{}, err
		}
	}
	if wire.IsZero(credential) {
		return Paired{}, errors.New("vault: the random source gave a zero credential")
	}
	slot, err := unlock.DeriveSlot(credential, connectorID, unlock.KindDevice, slotID)
	if err != nil {
		return Paired{}, err
	}
	slot.Wipe()
	wrapper, err := unlock.Wrap(rand.Reader, s.rootKey, slot.Public,
		unlock.WrapperAAD(connectorID, p.RecipientID, unlock.KindDevice, slotID, s.gate.Epoch))
	if err != nil {
		return Paired{}, err
	}

	// Step 1: the earlier pairings, from the database and the gate, get their markers.
	old, err := s.listedPairings(ctx)
	if err != nil {
		return Paired{}, err
	}
	marked := old
	if mutant("pair-without-markers") {
		marked = nil // a known step broken, for the crash harness's control run
	}
	if err := markers.MakeDir(s.root, connectorID, marked); err != nil {
		return Paired{}, err
	}
	if err := durable.Point("pair.marked"); err != nil {
		return Paired{}, err
	}

	// Step 2: one transaction, then the gate.
	if err := s.storePairing(ctx, old, now, storedPairing{
		recipientID: p.RecipientID, slotID: slotID, installation: installation, token: token,
		signingKey: signingKey, recipientKey: recipientKey, slotPublic: slot.Public, wrapper: wrapper,
	}); err != nil {
		return Paired{}, err
	}
	if err := s.repairGate(ctx); err != nil {
		return Paired{}, err
	}
	if err := durable.Point("pair.stored"); err != nil {
		return Paired{}, err
	}

	// Step 3: the earlier pairings' outboxes.
	for _, id := range old {
		if err := durable.RemoveAll("outbox", s.root.OutboxDir(id)); err != nil {
			return Paired{}, err
		}
	}
	p.Replaced = len(old)

	// Step 4: a new root. When it can't be made, it stays owed and the answer carries the epoch the
	// gate still publishes.
	p.Epoch = s.gate.Epoch
	switch err := s.Rotate(ctx, Change{}, now); {
	case err == nil:
		p.Epoch = s.gate.Epoch
	case durable.IsCrash(err):
		return Paired{}, err
	case errors.Is(err, ErrReopen):
		// The pointer moved: the new generation is current, but this session is gone.
		g, _, gerr := gate.Current(s.root)
		if gerr != nil {
			return Paired{}, errors.Join(err, gerr)
		}
		p.Epoch, p.RotateError = g.Epoch, err
	default:
		p.RotateError = err
	}

	// Step 5: the answer.
	aad := pair.EnrollmentAAD(connectorID, p.RecipientID, slotID, recipientKey, p.Epoch)
	enc, ct, err := pair.SealEnrollment(rand.Reader, credential, recipientKey, aad)
	if err != nil {
		return Paired{}, err
	}
	p.Answer = pair.Answer{
		BankKey: bankPublic, ConnectorID: connectorID, EnrollmentEnc: enc, EnrollmentCT: ct,
		RecipientID: p.RecipientID, RequestSHA256: wire.SHA256(body), Epoch: p.Epoch, Token: token, SlotID: slotID,
	}.Signed(bridgeKey)
	return p, nil
}

// listedPairings are the pairings that the database or the gate lists, each once.
func (s *Session) listedPairings(ctx context.Context) ([]wire.UUID, error) {
	seen := map[wire.UUID]bool{}
	var out []wire.UUID
	add := func(id wire.UUID) {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT recipient_id FROM pairing
        UNION SELECT recipient_id FROM slots WHERE kind = 'device'`)
	if err != nil {
		return nil, fmt.Errorf("vault: list the pairings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		var id wire.UUID
		copy(id[:], b) // the schema checks the length
		add(id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if s.gate.Pairing != nil {
		add(s.gate.Pairing.RecipientID)
	}
	for _, slot := range s.gate.Slots {
		if slot.Kind == unlock.KindDevice {
			add(slot.RecipientID)
		}
	}
	return out, nil
}

type storedPairing struct {
	recipientID, slotID, installation wire.UUID
	token                             []byte
	signingKey, recipientKey          []byte
	slotPublic                        []byte
	wrapper                           unlock.Wrapper
}

// storePairing is step 2's transaction. It writes before it reads, so it holds the write lock from
// its first statement.
func (s *Session) storePairing(ctx context.Context, old []wire.UUID, now time.Time, n storedPairing) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE vault_state SET rotation_owed = 1 WHERE singleton = 1`); err != nil {
		return fmt.Errorf("vault: owe a rotation: %w", err)
	}
	for _, id := range old {
		if _, err := revokeInTx(ctx, tx, id, now); err != nil {
			return err
		}
	}
	at := now.Unix()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO slots(slot_id, kind, recipient_id, public_key, wrapper_enc, wrapper_ct, created_at)
          VALUES (?, 'device', ?, ?, ?, ?, ?)`,
			[]any{n.slotID.Bytes(), n.recipientID.Bytes(), n.slotPublic, n.wrapper.Enc, n.wrapper.CT, at}},
		{`INSERT INTO pairing(singleton, recipient_id, slot_id, installation_id, token_sha256, signing_key,
          recipient_key, recipient_key_id, paired_at) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)`,
			[]any{n.recipientID.Bytes(), n.slotID.Bytes(), n.installation.Bytes(), wire.SHA256(n.token), n.signingKey,
				n.recipientKey, wire.KeyID(n.recipientKey), at}},
		{`INSERT INTO pairing_outbox(recipient_id, watermark, manifest_version) VALUES (?, 0, 0)`,
			[]any{n.recipientID.Bytes()}},
	} {
		if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
			return fmt.Errorf("vault: store the pairing: %w", err)
		}
	}
	return tx.Commit()
}

// PairingInfo is what the admin page shows of the pairing: ids and when it was made, nothing a phone
// keeps secret.
type PairingInfo struct {
	RecipientID    wire.UUID
	SlotID         wire.UUID
	InstallationID wire.UUID
	PairedAt       time.Time
}

// Pairing returns the stored pairing, or false when no phone is paired.
func (s *Session) Pairing(ctx context.Context) (PairingInfo, bool, error) {
	var r, slot, inst []byte
	var at int64
	err := s.db.QueryRowContext(ctx, `SELECT recipient_id, slot_id, installation_id, paired_at FROM pairing WHERE singleton = 1`).
		Scan(&r, &slot, &inst, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return PairingInfo{}, false, nil
	}
	if err != nil {
		return PairingInfo{}, false, err
	}
	// The schema checks every id's length.
	return PairingInfo{RecipientID: wire.UUID(r), SlotID: wire.UUID(slot), InstallationID: wire.UUID(inst),
		PairedAt: time.Unix(at, 0).UTC()}, true, nil
}
