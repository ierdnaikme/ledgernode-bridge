package vault

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

// DefaultBackupWait is how long `lnbridge backup` waits for an open vault to close.
const DefaultBackupWait = 30 * time.Second

// BackupReport describes the archive Backup wrote.
type BackupReport struct {
	Generation   vaultfs.Generation
	Epoch        uint64
	RotationOwed bool
}

// Backup waits up to wait for the vault to close, holds the vault lock, and writes a tar archive
// of the current generation (database, rollback journal if a crash left one, gate, a freshly
// computed checksum file, and last the pointer with keep set to null) to out (spec/storage.md,
// section 7). It needs no key and includes nothing from /identity or /data/outbox.
func Backup(ctx context.Context, root vaultfs.Root, out io.Writer, wait time.Duration) (BackupReport, error) {
	if !root.HasVault() {
		return BackupReport{}, vaultfs.ErrNoVault
	}
	if wait <= 0 {
		wait = DefaultBackupWait
	}
	lockCtx, cancel := context.WithTimeout(ctx, wait)
	lock, err := acquireLock(lockCtx, root)
	cancel()
	if err != nil {
		return BackupReport{}, err
	}
	defer lock.release()

	p, err := root.ReadPointer()
	if err != nil {
		return BackupReport{}, err
	}
	g, err := gate.ReadFile(root, p.Current)
	if err != nil {
		return BackupReport{}, err
	}
	if err := checkTorn(root, p.Current, g.ConnectorID); err != nil {
		return BackupReport{}, err
	}
	owed, err := RotationOwedOnDisk(root)
	if err != nil {
		return BackupReport{}, err
	}

	tw := tar.NewWriter(out)
	genDir := path.Join("vault", string(p.Current))
	for _, dir := range []string{"vault/", genDir + "/"} {
		if err := tw.WriteHeader(&tar.Header{
			Name:     dir,
			Mode:     int64(vaultfs.DirMode),
			Typeflag: tar.TypeDir,
		}); err != nil {
			return BackupReport{}, fmt.Errorf("backup: write dir %s: %w", dir, err)
		}
	}

	var sums vaultfs.Checksums
	if sums.Database, err = writeTarFile(tw, path.Join(genDir, "state.db"), root.DatabasePath(p.Current)); err != nil {
		return BackupReport{}, err
	}
	journalSum, err := writeTarFile(tw, path.Join(genDir, "state.db-journal"), root.JournalPath(p.Current))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return BackupReport{}, err
	}
	if err == nil {
		sums.Journal = journalSum
	}
	if sums.Gate, err = writeTarFile(tw, path.Join(genDir, "gate"), root.GatePath(p.Current)); err != nil {
		return BackupReport{}, err
	}

	checksumBytes, err := sums.Encode()
	if err != nil {
		return BackupReport{}, fmt.Errorf("backup: encode checksums: %w", err)
	}
	if err := writeTarBytes(tw, path.Join(genDir, "checksums"), checksumBytes); err != nil {
		return BackupReport{}, err
	}

	// Pointer is written last, with keep set to null, so an archive cut short has no pointer and
	// opens nowhere.
	ptrBytes, err := (vaultfs.Pointer{Current: p.Current}).Encode()
	if err != nil {
		return BackupReport{}, fmt.Errorf("backup: encode pointer: %w", err)
	}
	if err := writeTarBytes(tw, "vault/pointer", ptrBytes); err != nil {
		return BackupReport{}, err
	}
	if err := tw.Close(); err != nil {
		return BackupReport{}, fmt.Errorf("backup: close archive: %w", err)
	}

	return BackupReport{
		Generation:   p.Current,
		Epoch:        g.Epoch,
		RotationOwed: owed,
	}, nil
}

func writeTarFile(tw *tar.Writer, tarName, diskPath string) ([]byte, error) {
	f, err := os.Open(diskPath) //nolint:gosec // fixed vault file path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("backup: stat %s: %w", tarName, err)
	}
	if err := tw.WriteHeader(&tar.Header{
		Name:     tarName,
		Mode:     int64(vaultfs.FileMode),
		Size:     info.Size(),
		ModTime:  info.ModTime().UTC(),
		Typeflag: tar.TypeReg,
	}); err != nil {
		return nil, fmt.Errorf("backup: write header %s: %w", tarName, err)
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tw, h), io.LimitReader(f, info.Size())); err != nil {
		return nil, fmt.Errorf("backup: write %s: %w", tarName, err)
	}
	return h.Sum(nil), nil
}

func writeTarBytes(tw *tar.Writer, tarName string, data []byte) error {
	if err := tw.WriteHeader(&tar.Header{
		Name:     tarName,
		Mode:     int64(vaultfs.FileMode),
		Size:     int64(len(data)),
		Typeflag: tar.TypeReg,
	}); err != nil {
		return fmt.Errorf("backup: write header %s: %w", tarName, err)
	}
	if _, err := tw.Write(data); err != nil {
		return fmt.Errorf("backup: write %s: %w", tarName, err)
	}
	return nil
}
