package durable

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

var writeSteps = []string{"created", "half", "written", "synced", "renamed", "dirsynced"}

// At every step, an I/O error or a crash leaves the old file or the new one, never a part of either.
func TestWriteFileFaultAtEachStep(t *testing.T) {
	oldData := []byte("the old content, a little longer than the new")
	newData := []byte("the new content")
	for _, step := range writeSteps {
		for _, kind := range []string{"io", "crash"} {
			t.Run(step+"/"+kind, func(t *testing.T) {
				dir := t.TempDir()
				path := filepath.Join(dir, "pointer")
				if err := os.WriteFile(path, oldData, 0o600); err != nil {
					t.Fatal(err)
				}
				fault := errors.New("injected I/O error")
				if kind == "crash" {
					fault = ErrCrash
				}
				restore := SetHooks(Hooks{Point: func(name string) error {
					if name == "pointer."+step {
						return fault
					}
					return nil
				}})
				err := WriteFile("pointer", path, newData, 0o600)
				restore()
				if !errors.Is(err, fault) {
					t.Fatalf("error = %v, want the injected fault", err)
				}
				got, err := os.ReadFile(path) //nolint:gosec // a test directory
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != string(oldData) && string(got) != string(newData) {
					t.Fatalf("partial file: %q", got)
				}
				before := step == "created" || step == "half" || step == "written" || step == "synced"
				if before && string(got) != string(oldData) {
					t.Fatalf("the new file is visible before its rename")
				}
				temps := countTemps(t, dir)
				if kind == "io" && temps != 0 {
					t.Fatalf("an I/O error left %d temporary files", temps)
				}
				// Cleanup after a crash recognises what is left.
				if _, err := RemoveTemps("cleanup", dir); err != nil {
					t.Fatal(err)
				}
				if countTemps(t, dir) != 0 {
					t.Fatal("cleanup left a temporary file")
				}
			})
		}
	}
	// Control: without a fault the new content is there and nothing else.
	dir := t.TempDir()
	path := filepath.Join(dir, "pointer")
	if err := WriteFile("pointer", path, newData, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != string(newData) { //nolint:gosec // a test directory
		t.Fatalf("got %q", got)
	}
	if countTemps(t, dir) != 0 {
		t.Fatal("a clean write left a temporary file")
	}
}

// A crash between the temporary file's creation and its rename leaves a file that cleanup finds.
func TestCrashLeavesRecognisableTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	restore := SetHooks(Hooks{Point: func(name string) error {
		if name == "gate.written" {
			return ErrCrash
		}
		return nil
	}})
	_ = WriteFile("gate", filepath.Join(dir, "gate"), []byte("x"), 0o600)
	restore()
	if n := countTemps(t, dir); n != 1 {
		t.Fatalf("%d temporary files after a crash, want 1", n)
	}
	n, err := RemoveTemps("cleanup", dir)
	if err != nil || n != 1 {
		t.Fatalf("removed %d (%v)", n, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "publish-not-temporary"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if n, _ := RemoveTemps("cleanup", dir); n != 0 {
		t.Fatal("cleanup removed a file that is not temporary")
	}
}

func TestIsNoRoom(t *testing.T) {
	if !IsNoRoom(fmt.Errorf("write: %w", syscall.ENOSPC)) || !IsNoRoom(&os.PathError{Op: "write", Err: syscall.EDQUOT}) {
		t.Fatal("ENOSPC or EDQUOT not recognised")
	}
	for _, err := range []error{syscall.EIO, errors.New("database or disk is full"), errors.New("unable to open database file")} {
		if IsNoRoom(err) {
			t.Errorf("%v taken for a full disk", err)
		}
	}
	if !IsNoRoom(ErrNoRoom) {
		t.Fatal("ErrNoRoom is not recognised")
	}
}

func TestFreeBytes(t *testing.T) {
	free, err := FreeBytes(t.TempDir())
	if err != nil || free == 0 {
		t.Fatalf("free = %d, %v", free, err)
	}
	if err := HaveRoom(t.TempDir(), free+1<<40); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("HaveRoom with too little room: %v", err)
	}
	if err := HaveRoom(t.TempDir(), 1); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestRecorderSeesEveryChange(t *testing.T) {
	var ops []string
	restore := SetHooks(Hooks{Record: func(op Op) { ops = append(ops, op.Kind) }})
	defer restore()
	dir := t.TempDir()
	if err := WriteFile("f", filepath.Join(dir, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ops, ","); got != "create,filesync,rename,dirsync" {
		t.Fatalf("recorded %s", got)
	}
}

func countTemps(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if IsTemp(e.Name()) {
			n++
		}
	}
	return n
}
