package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// StatusSocketName is front's read-only status socket in the control directory, used by
// `lnbridge status` without touching the command socket or starting a vault process.
const StatusSocketName = "status.sock"

// StatusSocketPath is the status socket's path in dir.
func StatusSocketPath(dir string) string { return filepath.Join(dir, StatusSocketName) }

// FrontStatus is the keyless traffic summary front reports to `lnbridge status`.
type FrontStatus struct {
	Phone *time.Time `json:"phone,omitempty"`
	Admin *time.Time `json:"admin,omitempty"`
}

// ListenStatus listens on status.sock in dir (which must already satisfy checkDir).
func ListenStatus(dir string) (*net.UnixListener, error) {
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	path := StatusSocketPath(dir)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("control: %w", err)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("control: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("control: %w", err)
	}
	ln.SetUnlinkOnClose(true)
	return ln, nil
}

// ServeStatus answers each connection on status.sock with JSON from snapshot and closes it.
func ServeStatus(ctx context.Context, ln *net.UnixListener, snapshot func() FrontStatus, logger *log.Logger) {
	var wg sync.WaitGroup
	defer wg.Wait()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if logger != nil {
				logger.Printf("status socket: %v", err)
			}
			select {
			case <-time.After(100 * time.Millisecond):
			case <-ctx.Done():
				return
			}
			continue
		}
		wg.Go(func() {
			defer func() { _ = conn.Close() }()
			_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			b, err := json.Marshal(snapshot())
			if err != nil {
				return
			}
			_, _ = conn.Write(b)
		})
	}
}

// ReadStatus asks a running front for its status. It returns (status, true, nil) when front
// answered, or (zero, false, nil) when front is not running.
func ReadStatus(dir string) (FrontStatus, bool, error) {
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(context.Background(), "unix", StatusSocketPath(dir))
	if err != nil {
		return FrontStatus{}, false, nil
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var st FrontStatus
	if err := json.NewDecoder(conn).Decode(&st); err != nil {
		return FrontStatus{}, false, fmt.Errorf("control: decode status: %w", err)
	}
	return st, true, nil
}
