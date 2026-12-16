package vault

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

func extractTar(t *testing.T, data []byte, dst string) {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			t.Fatalf("tar next: %v", err)
		}
		target := filepath.Join(dst, filepath.Clean(hdr.Name))
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, vaultfs.DirMode); err != nil {
				t.Fatal(err)
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), vaultfs.DirMode); err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(target, b, vaultfs.FileMode); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// A backup taken after a crash (with open marks and a rollback journal still on disk) opens cleanly
// on another host with an empty /identity, and serves no phone until paired again.
func TestBackupAfterCrashOpensOnNewHost(t *testing.T) {
	t.Parallel()
	const pass = "correct-horse-battery-staple-99"
	root := vaultfs.Root{Data: t.TempDir(), Identity: t.TempDir()}
	ctx := t.Context()
	if _, err := Setup(ctx, root, []byte(pass), time.Now()); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, root, Passphrase([]byte(pass)), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a crash while open: leave a rollback journal file and open marks, drop DB & lock
	// without writing checksums.
	gen := s.Generation()
	s.abandon()
	if err := os.WriteFile(root.JournalPath(gen), []byte("simulated-journal"), vaultfs.FileMode); err != nil {
		t.Fatal(err)
	}

	// Backup succeeds without a key and computes checksums over state.db, state.db-journal and gate.
	var buf bytes.Buffer
	report, err := Backup(ctx, root, &buf, 2*time.Second)
	if err != nil {
		t.Fatalf("Backup after crash: %v", err)
	}
	if report.Generation != gen || report.RotationOwed {
		t.Fatalf("unexpected report: %+v", report)
	}

	// Restore on a brand-new host (fresh empty /identity).
	newHost := vaultfs.Root{Data: t.TempDir(), Identity: t.TempDir()}
	extractTar(t, buf.Bytes(), newHost.Data)

	// No open mark or identity was included; checksums match so Open succeeds on the new host.
	s2, err := Open(ctx, newHost, Passphrase([]byte(pass)), time.Now())
	if err != nil {
		t.Fatalf("Open on new host: %v", err)
	}
	// Verify markers directory is absent on the new host (no phone served until pair).
	if markers.HasDir(newHost, s2.ConnectorID()) {
		t.Fatal("new host should not have a markers directory from backup")
	}
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}
}

// An archive cut short (before vault/pointer) opens nowhere.
func TestBackupCutShortOpensNowhere(t *testing.T) {
	t.Parallel()
	const pass = "correct-horse-battery-staple-99"
	root := vaultfs.Root{Data: t.TempDir(), Identity: t.TempDir()}
	ctx := t.Context()
	if _, err := Setup(ctx, root, []byte(pass), time.Now()); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if _, err := Backup(ctx, root, &buf, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	// Truncate the archive before the trailing vault/pointer entry (last ~1536 bytes).
	full := buf.Bytes()
	cut := full[:len(full)-1536]

	dst := vaultfs.Root{Data: t.TempDir(), Identity: t.TempDir()}
	tr := tar.NewReader(bytes.NewReader(cut))
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		target := filepath.Join(dst.Data, filepath.Clean(hdr.Name))
		if hdr.Typeflag == tar.TypeDir {
			_ = os.MkdirAll(target, vaultfs.DirMode)
			continue
		}
		if hdr.Typeflag == tar.TypeReg {
			b, err := io.ReadAll(tr)
			if err != nil {
				break
			}
			_ = os.MkdirAll(filepath.Dir(target), vaultfs.DirMode)
			_ = os.WriteFile(target, b, vaultfs.FileMode)
		}
	}
	if dst.HasVault() {
		t.Fatal("truncated archive should not have written vault/pointer")
	}
	if _, err := Open(ctx, dst, Passphrase([]byte(pass)), time.Now()); !errors.Is(err, vaultfs.ErrNoVault) {
		t.Fatalf("Open on truncated archive: got %v, want ErrNoVault", err)
	}
}

// Backup waits for an open vault to close, holds the lock while writing (so a concurrent Open waits
// or returns ErrBusy when its context expires), and reports when a rotation is owed.
func TestBackupLockingAndRotationOwed(t *testing.T) {
	t.Parallel()
	const pass = "correct-horse-battery-staple-99"
	root := vaultfs.Root{Data: t.TempDir(), Identity: t.TempDir()}
	ctx := t.Context()
	if _, err := Setup(ctx, root, []byte(pass), time.Now()); err != nil {
		t.Fatal(err)
	}

	// Open the vault; Backup with a short wait returns ErrBusy.
	s, err := Open(ctx, root, Passphrase([]byte(pass)), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := Backup(ctx, root, &buf, 100*time.Millisecond); !errors.Is(err, ErrBusy) {
		t.Fatalf("Backup while open: got %v, want ErrBusy", err)
	}

	// Close the vault in the background while Backup waits: Backup succeeds.
	go func() {
		time.Sleep(100 * time.Millisecond)
		_ = s.Close()
	}()
	buf.Reset()
	if _, err := Backup(ctx, root, &buf, 2*time.Second); err != nil {
		t.Fatalf("Backup waiting for close: %v", err)
	}

	// Force rotation_owed in the gate and check Backup reports it.
	g, p, err := gate.Current(root)
	if err != nil {
		t.Fatal(err)
	}
	g.RotationOwed = true
	if err := gate.Publish(root, p.Current, g); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteChecksums(p.Current); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	report, err := Backup(ctx, root, &buf, 2*time.Second)
	if err != nil {
		t.Fatalf("Backup with rotation owed: %v", err)
	}
	if !report.RotationOwed {
		t.Fatal("expected report.RotationOwed == true")
	}

	// A concurrent Open while a blocking writer holds Backup's lock returns ErrBusy on timeout.
	started := make(chan struct{})
	release := make(chan struct{})
	bw := &blockingWriter{started: started, release: release}
	done := make(chan error, 1)
	go func() {
		_, err := Backup(ctx, root, bw, 2*time.Second)
		done <- err
	}()
	<-started
	shortCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	_, openErr := Open(shortCtx, root, Passphrase([]byte(pass)), time.Now())
	cancel()
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("blocking backup: %v", err)
	}
	if !errors.Is(openErr, ErrBusy) {
		t.Fatalf("Open during Backup: got %v, want ErrBusy", openErr)
	}
}

type blockingWriter struct {
	started chan struct{}
	release chan struct{}
	once    bool
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	if !w.once {
		w.once = true
		close(w.started)
		<-w.release
	}
	return len(p), nil
}
