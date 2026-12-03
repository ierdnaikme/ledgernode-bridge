package control

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// DefaultDir is the control socket's directory: in the container's /tmp, a tmpfs.
const DefaultDir = "/tmp/lnbridge"

// SocketName is the socket's name in its directory.
const SocketName = "control.sock"

// SocketPath is the socket's path in dir.
func SocketPath(dir string) string { return filepath.Join(dir, SocketName) }

// Listen makes dir (mode 0700) if it is missing, refuses one that another user or other users could
// open, and listens on the socket in it (mode 0600).
func Listen(dir string) (*net.UnixListener, error) {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("control: %w", err)
	}
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	path := SocketPath(dir)
	// A socket left by an earlier front of this container: nobody listens on it any more.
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

// checkDir refuses a directory that is a link, isn't this user's, or that anyone else may enter.
func checkDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("control: %s is not a directory", dir)
	}
	if fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("control: %s has mode %o, not 700", dir, fi.Mode().Perm())
	}
	if uid, ok := ownerOf(fi); ok && uid != os.Getuid() {
		return fmt.Errorf("control: %s belongs to user %d", dir, uid)
	}
	return nil
}

// Handover passes one command's connection, unread, to the vault process. The file is the caller's
// copy, closed after Handover returns. An error is shown to the person at the terminal.
type Handover func(ctx context.Context, conn *os.File) error

// Serve accepts connections until ctx ends and hands each one over unread. Front reads nothing on a
// connection; it writes only when the handover fails, to say why.
func Serve(ctx context.Context, ln *net.UnixListener, hand Handover, logger *log.Logger) {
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
				logger.Printf("control socket: %v", err)
			}
			// A transient failure, such as no descriptor left: wait a moment rather than spin.
			select {
			case <-time.After(100 * time.Millisecond):
			case <-ctx.Done():
				return
			}
			continue
		}
		wg.Go(func() { handle(ctx, conn, hand, logger) })
	}
}

func handle(ctx context.Context, conn *net.UnixConn, hand Handover, logger *log.Logger) {
	f, err := conn.File()
	_ = conn.Close()
	if err != nil {
		if logger != nil {
			logger.Printf("control socket: %v", err)
		}
		return
	}
	defer func() { _ = f.Close() }()
	if err := hand(ctx, f); err != nil {
		if logger != nil {
			logger.Printf("control socket: %v", err)
		}
		_ = f.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_ = WriteFrame(f, TypeExit, append([]byte{StatusFailed}, "Bridge could not run the command: "+err.Error()+"\n"...))
	}
}

func ownerOf(fi os.FileInfo) (int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}
