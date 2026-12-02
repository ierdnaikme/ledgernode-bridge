// Package markers holds the revoke markers (spec/storage.md, section 4): empty files
// /identity/revoked-<connector_id>/<recipient_id>. A marker shuts a phone out at once, needs no key,
// and is never removed.
package markers

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// betweenLooks runs between the look for the directory and the look for the marker; tests use it.
var betweenLooks func()

// HasDir reports whether the markers' directory exists. Without it no phone is served.
func HasDir(root vaultfs.Root, connectorID wire.UUID) bool {
	info, err := os.Lstat(root.RevokedDir(connectorID))
	return err == nil && info.IsDir()
}

// Refused reports whether a pairing is shut out: the directory is looked for first, the marker
// second. A missing or unreadable directory refuses every pairing; anything but a clear "no marker"
// refuses this one.
func Refused(root vaultfs.Root, connectorID, recipientID wire.UUID) bool {
	if !HasDir(root, connectorID) {
		return true
	}
	if betweenLooks != nil {
		betweenLooks()
	}
	_, err := os.Lstat(filepath.Join(root.RevokedDir(connectorID), recipientID.String()))
	return !errors.Is(err, os.ErrNotExist)
}

// Write writes one marker durably into an existing directory. A full disk fails it loudly, and the
// phone stays in.
func Write(root vaultfs.Root, connectorID, recipientID wire.UUID) error {
	if !HasDir(root, connectorID) {
		return errors.New("markers: the markers' directory is missing; only setup or pair makes it")
	}
	path := filepath.Join(root.RevokedDir(connectorID), recipientID.String())
	if err := durable.WriteFile("marker", path, nil, vaultfs.FileMode); err != nil {
		if durable.IsNoRoom(err) {
			return fmt.Errorf("no room on disk for the revoke marker; the phone is still in. Make room or stop the container: %w", err)
		}
		return fmt.Errorf("write the revoke marker: %w", err)
	}
	return nil
}

// MakeDir makes the markers' directory with the given markers already in it, by one rename of a
// prepared directory, so nobody ever sees the directory without them. If it exists, it writes the
// markers into it.
func MakeDir(root vaultfs.Root, connectorID wire.UUID, ids []wire.UUID) error {
	if HasDir(root, connectorID) {
		for _, id := range ids {
			if err := Write(root, connectorID, id); err != nil {
				return err
			}
		}
		return nil
	}
	tmp := filepath.Join(root.Identity, durable.TempPrefix+"revoked-"+wire.NewUUID().String())
	if err := os.Mkdir(tmp, vaultfs.DirMode); err != nil {
		return fmt.Errorf("prepare the markers' directory: %w", err)
	}
	if err := durable.Point("markers-dir.prepared"); err != nil {
		return err
	}
	for _, id := range ids {
		if err := durable.WriteFile("marker", filepath.Join(tmp, id.String()), nil, vaultfs.FileMode); err != nil {
			return err
		}
	}
	if err := durable.SyncDir("markers-dir", tmp); err != nil {
		return err
	}
	return durable.Rename("markers-dir", tmp, root.RevokedDir(connectorID))
}

// List returns the pairings that have a marker. Files that are no marker are ignored.
func List(root vaultfs.Root, connectorID wire.UUID) ([]wire.UUID, error) {
	entries, err := os.ReadDir(root.RevokedDir(connectorID))
	if err != nil {
		return nil, err
	}
	var out []wire.UUID
	for _, e := range entries {
		if id, err := wire.ParseUUID(e.Name()); err == nil && e.Type().IsRegular() {
			out = append(out, id)
		}
	}
	return out, nil
}

// RevokePhone is `lnbridge revoke-phone`: it reads the pointer and the gate (again after a flip) and
// writes the marker of the pairing the gate lists. It needs no key and takes no lock, so it works
// with front stopped. The rest follows at the next open.
func RevokePhone(root vaultfs.Root) (wire.UUID, error) {
	g, _, err := gate.Current(root)
	if err != nil {
		return wire.UUID{}, err
	}
	if g.Pairing == nil {
		return wire.UUID{}, errors.New("no phone is paired")
	}
	return g.Pairing.RecipientID, Write(root, g.ConnectorID, g.Pairing.RecipientID)
}
