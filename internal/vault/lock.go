package vault

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"golang.org/x/sys/unix"
)

// ErrBusy reports that another operation (such as backup or an open vault) holds the vault lock.
var ErrBusy = errors.New("vault: busy (another operation holds the lock)")

type vaultLock struct {
	f *os.File
}

// acquireLock takes an exclusive cross-process flock on /data/vault/.lock, waiting until ctx ends.
// The kernel releases flock automatically if the holding process dies.
func acquireLock(ctx context.Context, root vaultfs.Root) (*vaultLock, error) {
	path := filepath.Join(root.VaultDir(), ".lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, vaultfs.FileMode) //nolint:gosec // fixed path under vault root
	if err != nil {
		return nil, fmt.Errorf("vault: open lock: %w", err)
	}
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return &vaultLock{f: f}, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
			_ = f.Close()
			return nil, fmt.Errorf("vault: lock: %w", err)
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, ErrBusy
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func (l *vaultLock) release() {
	if l == nil || l.f == nil {
		return
	}
	_ = unix.Flock(int(l.f.Fd()), unix.LOCK_UN)
	_ = l.f.Close()
	l.f = nil
}
