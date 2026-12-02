package outbox

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"os"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	protooutbox "github.com/ierdnaikme/ledgernode-bridge/internal/proto/outbox"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// ErrNoManifest reports a pairing whose first manifest is not written yet: front answers 404.
var ErrNoManifest = errors.New("outbox: no manifest yet")

// Manifest makes the pairing's manifest from the database alone (spec/outbox.md, section 3): its
// version, and the open delivery's batches not yet acknowledged. With no open delivery nothing
// waits. It holds no time, so the same state gives the same bytes.
func Manifest(ctx context.Context, db DB, connectorID, recipient wire.UUID) (protooutbox.Manifest, error) {
	m := protooutbox.Manifest{ConnectorID: connectorID, RecipientID: recipient, Batches: []protooutbox.Batch{}}
	var version int64
	err := db.QueryRowContext(ctx, `SELECT manifest_version FROM pairing_outbox WHERE recipient_id = ?`,
		recipient.Bytes()).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return m, ErrNotPaired
	}
	if err != nil {
		return m, fmt.Errorf("outbox: read the manifest version: %w", err)
	}
	if version < 1 {
		return m, ErrNoManifest
	}
	m.Version = uint64(version)
	d, live, err := Live(ctx, db, recipient)
	if err != nil {
		return m, err
	}
	if !live || d.State != Open {
		return m, nil
	}
	batches, err := Batches(ctx, db, d.ID)
	if err != nil {
		return m, err
	}
	// The schema keeps batch_count and number within 1 to 256 and size above 0.
	m.DeliveryID, m.BatchCount = d.ID, uint64(d.BatchCount) //nolint:gosec // see above
	for _, b := range batches {
		if !b.AckedAt.IsZero() {
			continue
		}
		m.Batches = append(m.Batches, protooutbox.Batch{ExportID: b.ExportID,
			Number: uint64(b.Number), //nolint:gosec // see above
			SHA256: b.SHA256[:],
			Size:   uint64(b.Size), //nolint:gosec // see above
		})
	}
	return m, nil
}

// WriteManifest writes the pairing's signed manifest, made from the database alone, to its outbox
// directory, durably. Before the pairing's first manifest it writes nothing and returns
// ErrNoManifest.
func WriteManifest(ctx context.Context, db DB, root vaultfs.Root, connectorID, recipient wire.UUID,
	bankKey ed25519.PrivateKey) error {
	m, err := Manifest(ctx, db, connectorID, recipient)
	if err != nil {
		return err
	}
	if _, err := protooutbox.ParseManifestInner(m.Inner()); err != nil {
		return fmt.Errorf("outbox: the manifest made from the database is not valid: %w", err)
	}
	if err := MakeDir(root, recipient); err != nil {
		return err
	}
	return durable.WriteFile("manifest", root.ManifestPath(recipient), m.Signed(bankKey), vaultfs.FileMode)
}

// MakeDir makes the pairing's outbox directory if it is missing.
func MakeDir(root vaultfs.Root, recipient wire.UUID) error {
	if err := durable.Mkdir("outbox", root.OutboxRoot(), vaultfs.DirMode); err != nil {
		return err
	}
	return durable.Mkdir("outbox", root.OutboxDir(recipient), vaultfs.DirMode)
}

// RemoveBatchFiles deletes the files of the batches given, if they exist.
func RemoveBatchFiles(root vaultfs.Root, recipient wire.UUID, batches []Batch) error {
	for _, b := range batches {
		err := durable.Remove("batch", root.BatchPath(recipient, b.ExportID))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
