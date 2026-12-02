package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/outbox"
	protooutbox "github.com/ierdnaikme/ledgernode-bridge/internal/proto/outbox"
	vaultstate "github.com/ierdnaikme/ledgernode-bridge/internal/state"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

const (
	outboxBridgeVersion = "1.0.0"
	outboxAppVersion    = "1.0.0"
	// threeBatchRows is two full batches of 10,000 rows plus a third of 5.
	threeBatchRows = 20_005
	staleTempName  = ".publish-stale"
)

func init() {
	operations["outbox-build"] = operation{
		paired:     true,
		setup:      setupOutboxRows,
		run:        runOutboxBuild,
		beforeOpen: checkOutboxBuildBeforeOpen,
		check:      checkOutboxBuildAfterOpen,
	}
	operations["outbox-ack"] = operation{
		paired:     true,
		setup:      setupOutboxAck,
		run:        runOutboxOpenClose,
		beforeOpen: checkOutboxAckBeforeOpen,
		check:      checkOutboxAckAfterOpen,
	}
	operations["outbox-reject"] = operation{
		paired:     true,
		setup:      setupOutboxReject,
		run:        runOutboxOpenClose,
		beforeOpen: checkOutboxRejectBeforeOpen,
		check:      checkOutboxRejectAfterOpen,
	}
	operations["outbox-repair"] = operation{
		paired:     true,
		setup:      setupOutboxRepair,
		run:        runOutboxOpenClose,
		beforeOpen: checkOutboxRepairBeforeOpen,
		check:      checkOutboxRepairAfterOpen,
	}
}

func setupOutboxRows(ctx context.Context, h *harness) error {
	s, err := vault.Open(ctx, h.root, vault.Passphrase([]byte(h.st.Passphrase)), h.now)
	if err != nil {
		return err
	}
	account, err := seedThreeBatches(ctx, s, h.now)
	if err != nil {
		_ = s.Close()
		return err
	}
	h.st.Account = account.String()
	return s.Close()
}

func setupOutboxAck(ctx context.Context, h *harness) error {
	if err := prepareDelivery(ctx, h); err != nil {
		return err
	}
	g, err := currentGate(h)
	if err != nil {
		return err
	}
	if err := h.storeAck(g.ConnectorID, 0); err != nil {
		return err
	}
	return h.storeAck(g.ConnectorID, 1)
}

func setupOutboxReject(ctx context.Context, h *harness) error {
	if err := prepareDelivery(ctx, h); err != nil {
		return err
	}
	g, err := currentGate(h)
	if err != nil {
		return err
	}
	if err := h.storeAck(g.ConnectorID, 0); err != nil {
		return err
	}
	return h.storeReject(g.ConnectorID, 1, []string{h.st.Account})
}

func setupOutboxRepair(ctx context.Context, h *harness) error {
	if err := prepareDelivery(ctx, h); err != nil {
		return err
	}
	b2, err := wire.ParseUUID(h.st.Batches[1].ExportID)
	if err != nil {
		return err
	}
	if err := os.Remove(h.root.BatchPath(h.recipient(), b2)); err != nil {
		return err
	}
	stale := filepath.Join(h.root.OutboxDir(h.recipient()), staleTempName)
	if err := os.WriteFile(stale, []byte("leftover"), 0o600); err != nil {
		return err
	}
	old := h.now.Add(-2 * time.Hour)
	return os.Chtimes(stale, old, old)
}

func prepareDelivery(ctx context.Context, h *harness) error {
	s, err := vault.Open(ctx, h.root, vault.Passphrase([]byte(h.st.Passphrase)), h.now)
	if err != nil {
		return err
	}
	account, err := seedThreeBatches(ctx, s, h.now)
	if err != nil {
		_ = s.Close()
		return err
	}
	h.st.Account = account.String()
	out, err := s.Build(ctx, h.recipient(), outboxBridgeVersion, h.now)
	if err != nil {
		_ = s.Close()
		return err
	}
	if !out.Built || out.Cut.Batches != 3 {
		_ = s.Close()
		return fmt.Errorf("prepare delivery: want 3 batches, got built=%v batches=%d", out.Built, out.Cut.Batches)
	}
	batches, err := outbox.Batches(ctx, s.DB(), out.Delivery)
	if err != nil {
		_ = s.Close()
		return err
	}
	h.st.Delivery = out.Delivery.String()
	h.st.Batches = make([]batchRecord, len(batches))
	for i, b := range batches {
		h.st.Batches[i] = batchRecord{ExportID: b.ExportID.String(), Number: b.Number, LastRevision: b.LastRevision}
	}
	return s.Close()
}

func seedThreeBatches(ctx context.Context, s *vault.Session, now time.Time) (wire.UUID, error) {
	connID, accID := wire.NewUUID(), wire.NewUUID()
	at := now.Unix()
	tx, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		return wire.UUID{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO bank_connections(id, eb_session_id, aspsp_name, aspsp_country,
        valid_until, created_at, updated_at, provider, institution_id)
        VALUES (?, ?, 'Example bank', 'DE', ?, ?, ?, 'enable_banking', NULL)`,
		connID.Bytes(), "session-"+connID.String(), at+86400*90, at, at); err != nil {
		return wire.UUID{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO bank_accounts(source_account_key, connection_id, eb_account_uid,
        name, currency, iban_masked, needs_review, created_at, updated_at)
        VALUES (?, ?, ?, 'Example current account', 'EUR', 'XX00 **** 0001', 0, ?, ?)`,
		accID.Bytes(), connID.Bytes(), "uid-"+accID.String(), at, at); err != nil {
		return wire.UUID{}, err
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO transactions(source_account_key, identity_kind, identity,
        entry_reference, booking_date, value_date, amount_text, currency, credit_debit, status, remittance_json,
        source_content_digest, first_seen_at, last_changed_at, fetched_at, change_revision)
        VALUES (?, 'content', ?, ?, '2027-01-15', NULL, ?, 'EUR', 'debit', 'booked', '[]', ?, ?, ?, ?, ?)`)
	if err != nil {
		return wire.UUID{}, err
	}
	defer func() { _ = stmt.Close() }()
	accStr := accID.String()
	for rev := int64(1); rev <= threeBatchRows; rev++ {
		ref := fmt.Sprintf("REF-%d", rev)
		amt := fmt.Sprintf("%d.00", 100+rev)
		content := envelope.TransactionContent{
			SourceAccountKey: accStr,
			EntryReference:   &ref,
			BookingDate:      "2027-01-15",
			Amount:           amt,
			Currency:         "EUR",
			CreditDebit:      "debit",
			Status:           "booked",
		}
		digest, err := content.Digest()
		if err != nil {
			return wire.UUID{}, err
		}
		if _, err := stmt.ExecContext(ctx, accID.Bytes(), fmt.Sprintf("row-%d", rev), ref, amt, digest, at, at, at, rev); err != nil {
			return wire.UUID{}, err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE transaction_revision_state SET last_revision = ? WHERE singleton = 1`, threeBatchRows); err != nil {
		return wire.UUID{}, err
	}
	return accID, tx.Commit()
}

func runOutboxBuild(ctx context.Context, h *harness) error {
	s, err := vault.Open(ctx, h.root, vault.Passphrase([]byte(h.st.Passphrase)), h.now)
	if err != nil {
		return err
	}
	if _, err := s.Build(ctx, h.recipient(), outboxBridgeVersion, h.now); err != nil {
		if durable.IsCrash(err) || errors.Is(err, vault.ErrReopen) {
			return err
		}
		_ = s.Close()
		return err
	}
	return s.Close()
}

func runOutboxOpenClose(ctx context.Context, h *harness) error {
	s, err := vault.Open(ctx, h.root, vault.Passphrase([]byte(h.st.Passphrase)), h.now)
	if err != nil {
		return err
	}
	return s.Close()
}

func (h *harness) signPhone(op string, connectorID wire.UUID, body []byte) ([]byte, error) {
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), h.st.PhoneSigning)
	if err != nil {
		return nil, err
	}
	msg := wire.PhoneMessage(op, connectorID.String(), h.recipient().String(), "", body)
	sum := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig, nil
}

func (h *harness) storeAck(connectorID wire.UUID, idx int) error {
	delID, _ := wire.ParseUUID(h.st.Delivery)
	expID, _ := wire.ParseUUID(h.st.Batches[idx].ExportID)
	body := protooutbox.AckBody(delID, expID, uint64(h.st.Batches[idx].Number)) //nolint:gosec // 1 to 3
	sig, err := h.signPhone(wire.OpAck, connectorID, body)
	if err != nil {
		return err
	}
	return os.WriteFile(h.root.StatementPath(h.recipient(), expID, false), protooutbox.EncodeStored(sig, body), 0o600)
}

func (h *harness) storeReject(connectorID wire.UUID, idx int, accounts []string) error {
	delID, _ := wire.ParseUUID(h.st.Delivery)
	expID, _ := wire.ParseUUID(h.st.Batches[idx].ExportID)
	body := protooutbox.RejectBody(outboxAppVersion, delID, expID, uint64(h.st.Batches[idx].Number), //nolint:gosec // 1 to 3
		"decode.account_name_empty", accounts, []string{})
	sig, err := h.signPhone(wire.OpReject, connectorID, body)
	if err != nil {
		return err
	}
	return os.WriteFile(h.root.StatementPath(h.recipient(), expID, true), protooutbox.EncodeStored(sig, body), 0o600)
}

func currentGate(h *harness) (*gate.Gate, error) {
	p, err := h.root.ReadPointer()
	if err != nil {
		return nil, err
	}
	return gate.ReadFile(h.root, p.Current)
}

// frontState reads the pairing's outbox as front does (spec/outbox.md, section 8): stored statements
// first, each checked with the gate's signing key, and then the manifest, checked with the bank-data
// key. A missing manifest returns nil without error.
func (h *harness) frontState() (*protooutbox.Manifest, map[uint64]protooutbox.StoredKind, error) {
	g, err := currentGate(h)
	if err != nil {
		return nil, nil, err
	}
	if g.Pairing == nil {
		return nil, nil, errors.New("front: the gate lists no pairing")
	}
	recipient := h.recipient()
	var parsed []*protooutbox.Statement
	entries, err := os.ReadDir(h.root.OutboxDir(recipient))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	for _, e := range entries {
		exportID, reject, ok := vaultfs.ParseStatementName(e.Name())
		if !ok || !e.Type().IsRegular() {
			continue
		}
		raw, err := os.ReadFile(h.root.StatementPath(recipient, exportID, reject)) //nolint:gosec // the harness's own work directory
		if err != nil {
			return nil, nil, err
		}
		st, err := protooutbox.OpenStored(g.Pairing.SigningKey, g.ConnectorID, recipient, exportID, reject, raw)
		if err != nil {
			continue
		}
		parsed = append(parsed, st)
	}
	raw, err := os.ReadFile(h.root.ManifestPath(recipient)) //nolint:gosec // the harness's own work directory
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	m, _, err := protooutbox.OpenManifest(ed25519.PublicKey(h.st.BankPublic), raw)
	if err != nil {
		return nil, nil, fmt.Errorf("front: manifest does not verify: %w", err)
	}
	if m.ConnectorID != g.ConnectorID || m.RecipientID != recipient {
		return nil, nil, errors.New("front: manifest names another pairing or connector")
	}
	stored := map[uint64]protooutbox.StoredKind{}
	for _, st := range parsed {
		listed := m.Listed(st.ExportID)
		if listed == nil || st.DeliveryID != m.DeliveryID || st.Number != listed.Number {
			continue
		}
		if st.Reject {
			stored[st.Number] = protooutbox.StoredReject
		} else {
			stored[st.Number] = protooutbox.StoredAck
		}
	}
	return m, stored, nil
}

func (h *harness) checkListedBatchFiles(m *protooutbox.Manifest, skip wire.UUID, openEnvelope bool) error {
	for _, b := range m.Batches {
		if skip != (wire.UUID{}) && b.ExportID == skip {
			continue
		}
		raw, err := os.ReadFile(h.root.BatchPath(h.recipient(), b.ExportID)) //nolint:gosec // the harness's own work directory
		if err != nil {
			return fmt.Errorf("manifest lists batch %d (%s), but its file is unreadable: %w", b.Number, b.ExportID, err)
		}
		sum := sha256.Sum256(raw)
		if uint64(len(raw)) != b.Size || !bytes.Equal(sum[:], b.SHA256) {
			return fmt.Errorf("manifest batch %d (%s): file size or digest mismatch", b.Number, b.ExportID)
		}
		if openEnvelope {
			opened, err := envelope.Open(raw, h.st.PhoneRecipient, ed25519.PublicKey(h.st.BankPublic),
				envelope.OpenOptions{ExpectedConnectorID: m.ConnectorID, Now: h.now})
			if err != nil {
				return fmt.Errorf("batch %d (%s): open envelope: %w", b.Number, b.ExportID, err)
			}
			if wire.UUID(opened.Header.ExportID) != b.ExportID {
				return fmt.Errorf("batch %d: envelope export id mismatch", b.Number)
			}
		}
	}
	return nil
}

func checkDecision(m *protooutbox.Manifest, stored map[uint64]protooutbox.StoredKind,
	deliveryID, exportID wire.UUID, number uint64, reject bool, want protooutbox.Decision, wantWrite bool) error {
	got, write := protooutbox.Decide(m, stored, &protooutbox.Statement{
		DeliveryID: deliveryID, ExportID: exportID, Number: number, Reject: reject,
	})
	if got != want || write != wantWrite {
		kind := "ack"
		if reject {
			kind = "reject"
		}
		return fmt.Errorf("front decision for batch %d %s: got (%s, write=%v), want (%s, write=%v)",
			number, kind, got, write, want, wantWrite)
	}
	return nil
}

func (h *harness) batchIDs() (wire.UUID, []wire.UUID) {
	delID, _ := wire.ParseUUID(h.st.Delivery)
	ids := make([]wire.UUID, len(h.st.Batches))
	for i, b := range h.st.Batches {
		ids[i], _ = wire.ParseUUID(b.ExportID)
	}
	return delID, ids
}

type outboxInventory struct {
	batches    []wire.UUID
	statements int
	staleTemp  bool
}

func (h *harness) inventory() (outboxInventory, error) {
	var inv outboxInventory
	entries, err := os.ReadDir(h.root.OutboxDir(h.recipient()))
	if errors.Is(err, os.ErrNotExist) {
		return inv, nil
	}
	if err != nil {
		return inv, err
	}
	for _, e := range entries {
		if id, ok := vaultfs.ParseBatchName(e.Name()); ok {
			inv.batches = append(inv.batches, id)
		}
		if _, _, ok := vaultfs.ParseStatementName(e.Name()); ok {
			inv.statements++
		}
		if e.Name() == staleTempName {
			inv.staleTemp = true
		}
	}
	return inv, nil
}

func (h *harness) checkManifestMatchesDB(ctx context.Context, s *vault.Session) error {
	m, err := outbox.Manifest(ctx, s.DB(), s.ConnectorID(), h.recipient())
	if err != nil {
		return err
	}
	key, err := vaultstate.ReadSigningKey(ctx, s.DB().DB)
	if err != nil {
		return err
	}
	onDisk, err := os.ReadFile(h.root.ManifestPath(h.recipient())) //nolint:gosec // the harness's own work directory
	if err != nil {
		return err
	}
	if !bytes.Equal(onDisk, m.Signed(key)) {
		return errors.New("manifest on disk does not match the database")
	}
	return nil
}

func checkOutboxBuildBeforeOpen(_ context.Context, h *harness) error {
	m, stored, err := h.frontState()
	if err != nil {
		return err
	}
	if m == nil {
		return checkDecision(nil, stored, wire.NewUUID(), wire.NewUUID(), 1, false, protooutbox.Unavailable, false)
	}
	if m.Version != 1 || m.BatchCount != 3 || len(m.Batches) != 3 {
		return fmt.Errorf("manifest before open: version=%d count=%d batches=%d", m.Version, m.BatchCount, len(m.Batches))
	}
	if err := h.checkListedBatchFiles(m, wire.UUID{}, false); err != nil {
		return err
	}
	if err := checkDecision(m, stored, m.DeliveryID, m.Batches[0].ExportID, 1, false, protooutbox.Stored, true); err != nil {
		return err
	}
	return checkDecision(m, stored, m.DeliveryID, m.Batches[1].ExportID, 2, false, protooutbox.OutOfOrder, false)
}

func checkOutboxBuildAfterOpen(ctx context.Context, h *harness, _ *gate.Gate, pass string) error {
	s, err := vault.Open(ctx, h.root, vault.Passphrase([]byte(pass)), h.now)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	d, live, err := outbox.Live(ctx, s.DB(), h.recipient())
	if err != nil {
		return err
	}
	var version int64
	if err := s.DB().QueryRowContext(ctx, `SELECT manifest_version FROM pairing_outbox WHERE recipient_id = ?`,
		h.recipient().Bytes()).Scan(&version); err != nil {
		return err
	}
	m, stored, err := h.frontState()
	if err != nil {
		return err
	}
	inv, err := h.inventory()
	if err != nil {
		return err
	}
	if !live {
		if version != 0 || m != nil || len(inv.batches) != 0 {
			return fmt.Errorf("uncommitted build left state: version=%d manifest=%v batches=%d", version, m != nil, len(inv.batches))
		}
		return checkDecision(nil, stored, wire.NewUUID(), wire.NewUUID(), 1, false, protooutbox.Unavailable, false)
	}
	if d.State != outbox.Open || d.BatchCount != 3 || version != 1 {
		return fmt.Errorf("committed build: state=%s count=%d version=%d", d.State, d.BatchCount, version)
	}
	if m == nil || m.Version != 1 || m.DeliveryID != d.ID || len(m.Batches) != 3 {
		return fmt.Errorf("committed build manifest: %+v", m)
	}
	if err := h.checkManifestMatchesDB(ctx, s); err != nil {
		return err
	}
	if len(inv.batches) != 3 {
		return fmt.Errorf("want 3 batch files on disk, got %d", len(inv.batches))
	}
	if err := h.checkListedBatchFiles(m, wire.UUID{}, true); err != nil {
		return err
	}
	if err := checkDecision(m, stored, m.DeliveryID, m.Batches[0].ExportID, 1, false, protooutbox.Stored, true); err != nil {
		return err
	}
	return checkDecision(m, stored, m.DeliveryID, m.Batches[1].ExportID, 2, false, protooutbox.OutOfOrder, false)
}

func checkOutboxAckBeforeOpen(_ context.Context, h *harness) error {
	m, stored, err := h.frontState()
	if err != nil {
		return err
	}
	if m == nil {
		return errors.New("manifest vanished during ack processing")
	}
	if m.Version != 1 && m.Version != 2 {
		return fmt.Errorf("unexpected manifest version %d", m.Version)
	}
	if err := h.checkListedBatchFiles(m, wire.UUID{}, false); err != nil {
		return err
	}
	delID, ids := h.batchIDs()
	// Batch 3 must always be accepted by front: either manifest is v1 with stored acks 1 and 2,
	// or manifest is v2 listing only batch 3.
	if err := checkDecision(m, stored, delID, ids[2], 3, false, protooutbox.Stored, true); err != nil {
		return err
	}
	if m.Version == 1 {
		for i := range 2 {
			n := uint64(i + 1)
			if err := checkDecision(m, stored, delID, ids[i], n, false, protooutbox.Stored, false); err != nil {
				return err
			}
			if err := checkDecision(m, stored, delID, ids[i], n, true, protooutbox.Conflict, false); err != nil {
				return err
			}
		}
		return nil
	}
	for i := range 2 {
		n := uint64(i + 1)
		if err := checkDecision(m, stored, delID, ids[i], n, false, protooutbox.Settled, false); err != nil {
			return err
		}
		if err := checkDecision(m, stored, delID, ids[i], n, true, protooutbox.Settled, false); err != nil {
			return err
		}
	}
	return nil
}

func checkOutboxAckAfterOpen(ctx context.Context, h *harness, _ *gate.Gate, pass string) error {
	s, err := vault.Open(ctx, h.root, vault.Passphrase([]byte(pass)), h.now)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	d, live, err := outbox.Live(ctx, s.DB(), h.recipient())
	if err != nil || !live || d.State != outbox.Open {
		return fmt.Errorf("delivery after ack: live=%v state=%s err=%w", live, d.State, err)
	}
	wm, err := outbox.Watermark(ctx, s.DB(), h.recipient())
	if err != nil {
		return err
	}
	if wm != h.st.Batches[1].LastRevision {
		return fmt.Errorf("watermark=%d, want %d", wm, h.st.Batches[1].LastRevision)
	}
	if err := h.checkManifestMatchesDB(ctx, s); err != nil {
		return err
	}
	m, stored, err := h.frontState()
	if err != nil {
		return err
	}
	if m == nil || m.Version != 2 || len(m.Batches) != 1 || m.Batches[0].Number != 3 {
		return fmt.Errorf("manifest after ack: %+v", m)
	}
	inv, err := h.inventory()
	if err != nil {
		return err
	}
	if inv.statements != 0 || len(inv.batches) != 1 || inv.batches[0] != m.Batches[0].ExportID {
		return fmt.Errorf("outbox after ack: statements=%d batches=%d", inv.statements, len(inv.batches))
	}
	if err := h.checkListedBatchFiles(m, wire.UUID{}, false); err != nil {
		return err
	}
	delID, ids := h.batchIDs()
	if err := checkDecision(m, stored, delID, ids[0], 1, false, protooutbox.Settled, false); err != nil {
		return err
	}
	if err := checkDecision(m, stored, delID, ids[1], 2, false, protooutbox.Settled, false); err != nil {
		return err
	}
	return checkDecision(m, stored, delID, ids[2], 3, false, protooutbox.Stored, true)
}

func checkOutboxRejectBeforeOpen(_ context.Context, h *harness) error {
	m, stored, err := h.frontState()
	if err != nil {
		return err
	}
	if m == nil {
		return errors.New("manifest vanished during reject processing")
	}
	if m.Version != 1 && m.Version != 2 {
		return fmt.Errorf("unexpected manifest version %d", m.Version)
	}
	if err := h.checkListedBatchFiles(m, wire.UUID{}, false); err != nil {
		return err
	}
	delID, ids := h.batchIDs()
	if m.Version == 1 {
		if err := checkDecision(m, stored, delID, ids[0], 1, false, protooutbox.Stored, false); err != nil {
			return err
		}
		if err := checkDecision(m, stored, delID, ids[1], 2, true, protooutbox.Stored, false); err != nil {
			return err
		}
		if err := checkDecision(m, stored, delID, ids[1], 2, false, protooutbox.Conflict, false); err != nil {
			return err
		}
		return checkDecision(m, stored, delID, ids[2], 3, false, protooutbox.OutOfOrder, false)
	}
	if len(m.Batches) != 0 {
		return fmt.Errorf("v2 manifest after reject still lists %d batches", len(m.Batches))
	}
	if err := checkDecision(m, stored, delID, ids[0], 1, false, protooutbox.Settled, false); err != nil {
		return err
	}
	if err := checkDecision(m, stored, delID, ids[1], 2, true, protooutbox.Settled, false); err != nil {
		return err
	}
	return checkDecision(m, stored, delID, ids[2], 3, false, protooutbox.Settled, false)
}

func checkOutboxRejectAfterOpen(ctx context.Context, h *harness, current *gate.Gate, pass string) error {
	if !current.RowsLeftOut || current.BuildsPaused {
		return fmt.Errorf("gate flags after reject: rows_left_out=%v builds_paused=%v", current.RowsLeftOut, current.BuildsPaused)
	}
	s, err := vault.Open(ctx, h.root, vault.Passphrase([]byte(pass)), h.now)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	_, live, err := outbox.Live(ctx, s.DB(), h.recipient())
	if err != nil || live {
		return fmt.Errorf("delivery after reject: live=%v err=%w", live, err)
	}
	delID, ids := h.batchIDs()
	d, err := outbox.Get(ctx, s.DB(), delID)
	if err != nil || d.State != outbox.Void {
		return fmt.Errorf("delivery after reject: state=%s err=%w", d.State, err)
	}
	wm, err := outbox.Watermark(ctx, s.DB(), h.recipient())
	if err != nil || wm != h.st.Batches[0].LastRevision {
		return fmt.Errorf("watermark=%d, want %d (err=%w)", wm, h.st.Batches[0].LastRevision, err)
	}
	var leftOut int
	if err := s.DB().QueryRowContext(ctx, `SELECT count(*) FROM left_out_accounts`).Scan(&leftOut); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if leftOut != 1 {
		return fmt.Errorf("left_out_accounts=%d, want 1", leftOut)
	}
	if err := h.checkManifestMatchesDB(ctx, s); err != nil {
		return err
	}
	m, stored, err := h.frontState()
	if err != nil {
		return err
	}
	if m == nil || m.Version != 2 || len(m.Batches) != 0 {
		return fmt.Errorf("manifest after reject: %+v", m)
	}
	inv, err := h.inventory()
	if err != nil {
		return err
	}
	if inv.statements != 0 || len(inv.batches) != 0 {
		return fmt.Errorf("outbox after reject: statements=%d batches=%d", inv.statements, len(inv.batches))
	}
	for i := range 3 {
		if err := checkDecision(m, stored, delID, ids[i], uint64(i+1), false, protooutbox.Settled, false); err != nil {
			return err
		}
	}
	return nil
}

func checkOutboxRepairBeforeOpen(_ context.Context, h *harness) error {
	m, stored, err := h.frontState()
	if err != nil {
		return err
	}
	if m == nil {
		return errors.New("manifest vanished during repair")
	}
	if m.Version != 1 && m.Version != 2 {
		return fmt.Errorf("unexpected manifest version %d", m.Version)
	}
	delID, ids := h.batchIDs()
	if m.Version == 1 {
		// Batch 2 was removed in setup; batches 1 and 3 must remain until the manifest is replaced.
		return h.checkListedBatchFiles(m, ids[1], false)
	}
	if len(m.Batches) != 0 {
		return fmt.Errorf("v2 manifest after repair still lists %d batches", len(m.Batches))
	}
	for i := range 3 {
		if err := checkDecision(m, stored, delID, ids[i], uint64(i+1), false, protooutbox.Settled, false); err != nil {
			return err
		}
	}
	return nil
}

func checkOutboxRepairAfterOpen(ctx context.Context, h *harness, _ *gate.Gate, pass string) error {
	s, err := vault.Open(ctx, h.root, vault.Passphrase([]byte(pass)), h.now)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	_, live, err := outbox.Live(ctx, s.DB(), h.recipient())
	if err != nil || live {
		return fmt.Errorf("delivery after repair: live=%v err=%w", live, err)
	}
	delID, ids := h.batchIDs()
	d, err := outbox.Get(ctx, s.DB(), delID)
	if err != nil || d.State != outbox.Void {
		return fmt.Errorf("delivery after repair: state=%s err=%w", d.State, err)
	}
	if err := h.checkManifestMatchesDB(ctx, s); err != nil {
		return err
	}
	m, stored, err := h.frontState()
	if err != nil {
		return err
	}
	if m == nil || m.Version != 2 || len(m.Batches) != 0 {
		return fmt.Errorf("manifest after repair: %+v", m)
	}
	inv, err := h.inventory()
	if err != nil {
		return err
	}
	if len(inv.batches) != 0 || inv.staleTemp {
		return fmt.Errorf("outbox after repair: batches=%d staleTemp=%v", len(inv.batches), inv.staleTemp)
	}
	for i := range 3 {
		if err := checkDecision(m, stored, delID, ids[i], uint64(i+1), false, protooutbox.Settled, false); err != nil {
			return err
		}
	}
	return nil
}
