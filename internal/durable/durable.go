// Package durable is the one way Bridge writes, renames and removes the files that front or a later
// open relies on: write, fsync, rename, fsync of the directory (spec/storage.md, section 1).
//
// Every step passes a named fault point. Production installs no hooks; tests install them to fail,
// crash or record at exactly one step.
package durable

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// TempPrefix starts the name of every temporary file this package writes. Cleanup after a crash
// removes files with this prefix.
const TempPrefix = ".publish-"

// ErrCrash, returned by a fault point, stops the operation at once without any cleanup, as a kill
// would. Every other error from a fault point is an I/O error, after which the operation cleans up.
var ErrCrash = errors.New("durable: simulated crash")

// Op is one file-system change, for a recorder that models what a power cut may lose.
type Op struct {
	Kind string // "create", "filesync", "rename", "remove", "dirsync", "mkdir"
	Path string
	To   string
}

// Hooks are installed only by tests.
type Hooks struct {
	// Point is called at every named step. A non-nil error fails the step.
	Point func(name string) error
	// Record is called after each change, in order.
	Record func(Op)
}

var (
	hooksMu sync.RWMutex
	hooks   Hooks
)

// SetHooks installs hooks and returns a function that restores the previous ones.
func SetHooks(h Hooks) (restore func()) {
	hooksMu.Lock()
	old := hooks
	hooks = h
	hooksMu.Unlock()
	return func() {
		hooksMu.Lock()
		hooks = old
		hooksMu.Unlock()
	}
}

// Point runs the named fault point. Code outside this package uses it for steps of its own, such as
// a database commit.
func Point(name string) error {
	hooksMu.RLock()
	p := hooks.Point
	hooksMu.RUnlock()
	if p == nil {
		return nil
	}
	return p(name)
}

func record(op Op) {
	hooksMu.RLock()
	r := hooks.Record
	hooksMu.RUnlock()
	if r != nil {
		r(op)
	}
}

// IsCrash reports a simulated crash.
func IsCrash(err error) bool { return errors.Is(err, ErrCrash) }

// WriteFile writes data to path durably: a temporary file in the same directory, write, fsync,
// rename over path, fsync of the directory. A reader sees the old file or the new one, never a part.
func WriteFile(label, path string, data []byte, perm os.FileMode) (returned error) {
	dir := filepath.Dir(path)
	raw := make([]byte, 8)
	_, _ = rand.Read(raw)
	tmp := filepath.Join(dir, TempPrefix+hex.EncodeToString(raw))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm) //nolint:gosec // the path is built from the caller's directory and a random name
	if err != nil {
		return fmt.Errorf("create %s: %w", label, err)
	}
	record(Op{Kind: "create", Path: tmp})
	crashed := false
	defer func() {
		if returned != nil && !crashed {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	step := func(name string) error {
		err := Point(label + "." + name)
		if IsCrash(err) {
			crashed = true
		}
		return err
	}
	if err := step("created"); err != nil {
		return err
	}
	half := len(data) / 2
	if _, err := f.Write(data[:half]); err != nil {
		return fmt.Errorf("write %s: %w", label, err)
	}
	if err := step("half"); err != nil {
		return err
	}
	if _, err := f.Write(data[half:]); err != nil {
		return fmt.Errorf("write %s: %w", label, err)
	}
	if err := step("written"); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", label, err)
	}
	record(Op{Kind: "filesync", Path: tmp})
	if err := step("synced"); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", label, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename %s: %w", label, err)
	}
	record(Op{Kind: "rename", Path: tmp, To: path})
	if err := Point(label + ".renamed"); err != nil {
		crashed = IsCrash(err)
		return err
	}
	if label == "pointer" && mutant("pointer-no-dirsync") {
		return nil
	}
	return SyncDir(label, dir)
}

// SyncDir makes the renames, creations and removals in a directory durable.
func SyncDir(label, dir string) error {
	d, err := os.Open(dir) //nolint:gosec // a directory the caller owns
	if err != nil {
		return fmt.Errorf("open directory for %s: %w", label, err)
	}
	err = d.Sync()
	_ = d.Close()
	if err != nil {
		return fmt.Errorf("sync directory for %s: %w", label, err)
	}
	record(Op{Kind: "dirsync", Path: dir})
	return Point(label + ".dirsynced")
}

// Remove deletes one file, if it exists, and syncs its directory.
func Remove(label, path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", label, err)
	}
	record(Op{Kind: "remove", Path: path})
	if err := Point(label + ".removed"); err != nil {
		return err
	}
	return SyncDir(label, filepath.Dir(path))
}

// RemoveAll deletes a directory tree, if it exists, and syncs its parent.
func RemoveAll(label, path string) error {
	if err := os.RemoveAll(path); err != nil {
		return fmt.Errorf("remove %s: %w", label, err)
	}
	record(Op{Kind: "remove", Path: path})
	if err := Point(label + ".removed"); err != nil {
		return err
	}
	return SyncDir(label, filepath.Dir(path))
}

// Rename renames a file or directory and syncs the target's directory (and the source's, when it
// differs).
func Rename(label, from, to string) error {
	if err := os.Rename(from, to); err != nil {
		return fmt.Errorf("rename %s: %w", label, err)
	}
	record(Op{Kind: "rename", Path: from, To: to})
	if err := Point(label + ".renamed"); err != nil {
		return err
	}
	if filepath.Dir(from) != filepath.Dir(to) {
		if err := SyncDir(label, filepath.Dir(from)); err != nil {
			return err
		}
	}
	return SyncDir(label, filepath.Dir(to))
}

// Mkdir makes one directory, if it does not exist, and syncs its parent.
func Mkdir(label, path string, perm os.FileMode) error {
	if err := os.Mkdir(path, perm); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("make %s: %w", label, err)
		}
		return nil
	}
	record(Op{Kind: "mkdir", Path: path})
	if err := Point(label + ".made"); err != nil {
		return err
	}
	return SyncDir(label, filepath.Dir(path))
}

// IsTemp reports a name this package gives its temporary files.
func IsTemp(name string) bool { return strings.HasPrefix(name, TempPrefix) }

// RemoveTemps deletes every temporary file a crash left in dir and syncs dir if it removed any.
func RemoveTemps(label, dir string) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("list %s: %w", label, err)
	}
	n := 0
	for _, e := range entries {
		if !IsTemp(e.Name()) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return n, fmt.Errorf("remove a temporary file of %s: %w", label, err)
		}
		n++
	}
	if n > 0 {
		return n, SyncDir(label, dir)
	}
	return 0, nil
}

// FreeBytes asks the file system how many bytes a process without privileges may still write under
// path. Room is never read from SQLite's error text (spec/operations.md, section 7).
func FreeBytes(path string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, fmt.Errorf("ask the file system for room: %w", err)
	}
	return st.Bavail * uint64(st.Bsize), nil //nolint:gosec // the block size is a small positive number
}

// IsNoRoom reports an error the file system gave for want of room: ENOSPC or EDQUOT, and nothing
// else, either as an errno or as another package's typed error a reader registered for it.
func IsNoRoom(err error) bool {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		return true
	}
	for _, read := range noRoomReaders {
		if read(err) {
			return true
		}
	}
	return false
}

// noRoomReaders recognize a want of room in errors that carry no errno IsNoRoom can unwrap, such as
// SQLite's, which reports a full disk as its own result code.
var noRoomReaders []func(error) bool

// RegisterNoRoom adds a reader to IsNoRoom. Call it only from a package's init.
func RegisterNoRoom(read func(error) bool) {
	noRoomReaders = append(noRoomReaders, read)
}

// ErrNoRoom is returned by HaveRoom when the file system has less room than asked.
var ErrNoRoom = fmt.Errorf("durable: not enough room on disk: %w", syscall.ENOSPC)

// HaveRoom returns ErrNoRoom unless at least need bytes are free under path.
func HaveRoom(path string, need uint64) error {
	free, err := FreeBytes(path)
	if err != nil {
		return err
	}
	if free < need {
		return ErrNoRoom
	}
	return nil
}
