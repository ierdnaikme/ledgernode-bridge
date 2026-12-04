package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/sqlcipher"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// ErrTornCopy refuses a copy of /data that nobody closed and no crash here explains
// (spec/storage.md, section 6).
const ErrTornCopy wire.Name = "vault.torn_copy"

const openMarkSize = 32

// readMarks returns the open mark on each volume, nil where there is none.
func readMarks(root vaultfs.Root, connectorID wire.UUID) (identity, data []byte, err error) {
	read := func(path string) ([]byte, error) {
		b, err := os.ReadFile(path) //nolint:gosec // a path vaultfs builds under the volume roots
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("vault: read an open mark: %w", err)
		}
		return b, nil
	}
	if identity, err = read(root.OpenMarkIdentityPath(connectorID)); err != nil {
		return nil, nil, err
	}
	if data, err = read(root.OpenMarkDataPath()); err != nil {
		return nil, nil, err
	}
	return identity, data, nil
}

// crashedHere reports the same open mark in both places: an open of this installation that did not
// end. A copy of /data alone can't show that.
func crashedHere(root vaultfs.Root, connectorID wire.UUID) (bool, error) {
	identity, data, err := readMarks(root, connectorID)
	if err != nil {
		return false, err
	}
	return len(identity) == openMarkSize && bytes.Equal(identity, data), nil
}

// checkTorn requires a checksum file that matches the generation's files, or the same open mark in
// both places.
func checkTorn(root vaultfs.Root, gen vaultfs.Generation, connectorID wire.UUID) error {
	stored, err := root.ReadChecksums(gen)
	if err == nil {
		now, err := root.ComputeChecksums(gen)
		if err == nil && stored.Equal(now) {
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, vaultfs.ErrChecksumsInvalid) {
		return fmt.Errorf("vault: read the checksum file: %w", err)
	}
	crashed, err := crashedHere(root, connectorID)
	if err != nil {
		return err
	}
	if crashed {
		return nil
	}
	return ErrTornCopy
}

// writeMarks keeps a mark a crash left in both places; otherwise it writes a new random mark to
// /identity first and to /data second, and only then removes the generation's checksum file.
func writeMarks(root vaultfs.Root, gen vaultfs.Generation, connectorID wire.UUID) error {
	if mutant("checksums-before-marks") {
		if err := durable.Remove("checksums", root.ChecksumsPath(gen)); err != nil {
			return err
		}
	}
	crashed, err := crashedHere(root, connectorID)
	if err != nil {
		return err
	}
	if !crashed {
		mark := make([]byte, openMarkSize)
		if _, err := rand.Read(mark); err != nil {
			return err
		}
		if err := durable.WriteFile("open-mark-identity", root.OpenMarkIdentityPath(connectorID), mark, vaultfs.FileMode); err != nil {
			return err
		}
		if err := durable.WriteFile("open-mark-data", root.OpenMarkDataPath(), mark, vaultfs.FileMode); err != nil {
			return err
		}
	}
	return durable.Remove("checksums", root.ChecksumsPath(gen))
}

// removeMarks runs at close, after the checksum file is written: /data's mark first, then /identity's.
func removeMarks(root vaultfs.Root, connectorID wire.UUID) error {
	if err := durable.Remove("open-mark-data", root.OpenMarkDataPath()); err != nil {
		return err
	}
	return durable.Remove("open-mark-identity", root.OpenMarkIdentityPath(connectorID))
}

// TornGeneration names the current generation when its open refuses it as a torn copy, so that the
// command can name it before it asks for the passphrase. It returns "" when the copy is not torn.
func TornGeneration(root vaultfs.Root) (vaultfs.Generation, error) {
	p, err := root.ReadPointer()
	if err != nil {
		return "", err
	}
	g, err := gate.ReadFile(root, p.Current)
	if err != nil {
		return "", err
	}
	err = checkTorn(root, p.Current, g.ConnectorID)
	if errors.Is(err, ErrTornCopy) {
		return p.Current, nil
	}
	return "", err
}

// AcceptCopy takes the current generation as it is, after a crash together with a lost /identity, or
// a copy the owner chooses to trust: it opens the database with the credential, runs SQLite's integrity
// check, and writes a new checksum file only if that passes. A torn database may lose its last changes.
func AcceptCopy(ctx context.Context, root vaultfs.Root, cred Credential) (vaultfs.Generation, error) {
	if !root.HasVault() {
		return "", vaultfs.ErrNoVault
	}
	// Held like every other change to the vault, so a backup or an open can't run beside it.
	lock, err := acquireLock(ctx, root)
	if err != nil {
		return "", err
	}
	defer lock.release()
	p, err := root.ReadPointer()
	if err != nil {
		return "", err
	}
	g, err := gate.ReadFile(root, p.Current)
	if err != nil {
		return "", err
	}
	rootKey, _, err := openRoot(g, cred)
	if err != nil {
		return "", err
	}
	key := deriveStorageKey(rootKey, g)
	wire.Wipe(rootKey)
	db, err := sqlcipher.Open(ctx, root.DatabasePath(p.Current), key)
	wire.Wipe(key[:])
	if err != nil {
		return "", err
	}
	err = sqlcipher.CheckIntegrity(ctx, db.DB)
	if cerr := db.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", fmt.Errorf("vault: the copy fails the integrity check: %w", err)
	}
	if err := root.WriteChecksums(p.Current); err != nil {
		return "", err
	}
	if err := removeMarks(root, g.ConnectorID); err != nil {
		return "", err
	}
	return p.Current, nil
}
