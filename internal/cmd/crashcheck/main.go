// Command crashcheck stops one vault operation at every fault point it passes and checks what is left
// (spec/storage.md, section 8).
//
// Each operation runs alone in a child process. The child is killed for real (SIGKILL) at the nth
// fault point, or sees an injected I/O error there, or finds the disk full from there on. A second
// child then opens what is left and checks it: exactly one complete generation, nothing a crash left
// behind once the next open has run, no rotation owed, the change either done or not done, and an
// old secret with an old gate opening nothing current.
//
// Build it with the fakebank tag and set LNB_TEST_ARGON2_KIB to keep each process small. Full-disk
// runs need a small file system of their own (a size-limited tmpfs), and refuse to run elsewhere.
// The powercut mode models what a power cut leaves; the blockcut mode cuts the power under a real
// file system on a block device that drops writes (see blockcut.go), with -work on that file system.
//
// Usage:
//
//	crashcheck [-mode kill|ioerror|fulldisk|powercut|blockcut] [-device cmd] [-ops a,b] [-work dir] [-expect-failures]
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const childEnv = "LNB_CRASHCHECK_CHILD"

func main() {
	if os.Getenv(childEnv) == "1" {
		os.Exit(childMain(os.Args[1:]))
	}
	os.Exit(driverMain(os.Args[0], os.Args[1:], os.Stdout))
}

// Modes of stopping an operation.
const (
	ModeKill     = "kill"
	ModeIOError  = "ioerror"
	ModeFullDisk = "fulldisk"
	ModePowerCut = "powercut"
)

// Result is one operation's run.
type Result struct {
	Op       string
	Points   []string
	Failures []string
	// Refused counts the runs whose operation returned an error (I/O error and full-disk modes). None
	// means the fault never reached the operation, and the run proves nothing.
	Refused int
}

func driverMain(self string, args []string, out *os.File) int {
	flags := flag.NewFlagSet("crashcheck", flag.ContinueOnError)
	mode := flags.String("mode", ModeKill, "kill, ioerror, fulldisk, powercut or blockcut")
	deviceFlag := flags.String("device", "", "blockcut: the command that drops writes and remounts (called with drop or remount)")
	opsFlag := flags.String("ops", strings.Join(OpNames(), ","), "operations to run")
	work := flags.String("work", "", "work directory (default: a new temporary directory)")
	expectFailures := flags.Bool("expect-failures", false, "succeed only if some check fails (a control run)")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	deviceCommand = strings.Fields(*deviceFlag)
	if *mode == ModeBlockCut && (len(deviceCommand) == 0 || *work == "") {
		_, _ = fmt.Fprintln(out, "crashcheck: blockcut needs -device and a -work directory on that device")
		return 2
	}
	dir := *work
	if dir == "" {
		var err error
		if dir, err = os.MkdirTemp("", "crashcheck-"); err != nil {
			_, _ = fmt.Fprintln(out, err)
			return 2
		}
		defer func() { _ = os.RemoveAll(dir) }()
	}
	results, err := Run(context.Background(), self, *mode, strings.Split(*opsFlag, ","), dir)
	if err != nil {
		_, _ = fmt.Fprintln(out, "crashcheck:", err)
		return 2
	}
	failed := 0
	for _, r := range results {
		_, _ = fmt.Fprintf(out, "%s %s: %d points, %d refused, %d failures\n", *mode, r.Op, len(r.Points), r.Refused, len(r.Failures))
		for _, f := range r.Failures {
			_, _ = fmt.Fprintln(out, "  FAIL", f)
		}
		failed += len(r.Failures)
	}
	if *expectFailures {
		if failed == 0 {
			_, _ = fmt.Fprintln(out, "crashcheck: the control run found no failure, so the harness proves nothing")
			return 1
		}
		return 0
	}
	if failed > 0 {
		return 1
	}
	return 0
}

// Run stops each operation at each of its points in one mode and checks the result.
func Run(ctx context.Context, self, mode string, ops []string, work string) ([]Result, error) {
	if mode != ModeKill && mode != ModeIOError && mode != ModeFullDisk && mode != ModePowerCut && mode != ModeBlockCut {
		return nil, fmt.Errorf("unknown mode %q", mode)
	}
	if mode == ModeFullDisk {
		if err := smallFileSystem(work); err != nil {
			return nil, err
		}
	}
	var results []Result
	for _, op := range ops {
		if _, ok := operations[op]; !ok {
			return nil, fmt.Errorf("unknown operation %q", op)
		}
		r, err := runOp(ctx, self, mode, op, filepath.Join(work, op))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", op, err)
		}
		results = append(results, r)
	}
	return results, nil
}

// smallFileSystem refuses to fill anything but a small file system of its own.
func smallFileSystem(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return err
	}
	total := st.Blocks * uint64(st.Bsize) //nolint:gosec // the block size is a small positive number
	if total > 1<<30 {
		return fmt.Errorf("full-disk runs need a file system under 1 GiB (a size-limited tmpfs); %s has %d MiB", dir, total>>20)
	}
	return nil
}

func runOp(ctx context.Context, self, mode, op, dir string) (Result, error) {
	r := Result{Op: op}
	base := filepath.Join(dir, "base")
	if _, err := child(ctx, self, "prepare", op, base); err != nil {
		return r, fmt.Errorf("prepare: %w", err)
	}
	if mode == ModeBlockCut {
		// What is prepared survives every cut.
		if err := syncFS(dir); err != nil {
			return r, err
		}
	}
	// One undisturbed run lists the points.
	listed := filepath.Join(dir, "list")
	if err := copyTree(base, listed); err != nil {
		return r, err
	}
	lister := "list"
	switch mode {
	case ModePowerCut:
		lister = "listpower"
	case ModeBlockCut:
		lister = "listblock"
	}
	b, err := child(ctx, self, "do", op, listed, lister, "-1")
	if err != nil {
		return r, fmt.Errorf("list points: %w", err)
	}
	if err := json.Unmarshal(b, &r.Points); err != nil {
		return r, fmt.Errorf("list points: %w", err)
	}
	if len(r.Points) == 0 {
		return r, errors.New("the operation passes no fault point")
	}
	if _, err := child(ctx, self, "verify", op, listed); err != nil {
		r.Failures = append(r.Failures, fmt.Sprintf("undisturbed run: %v", err))
	}
	_ = os.RemoveAll(listed)

	at := make([]int, 0, len(r.Points)+1)
	if mode == ModeFullDisk {
		at = append(at, beforeStart)
	}
	for i := range r.Points {
		at = append(at, i)
	}
	for _, i := range at {
		name := "before the operation"
		if i >= 0 {
			name = r.Points[i]
		}
		run := filepath.Join(dir, "run-"+strconv.Itoa(i))
		if err := copyTree(base, run); err != nil {
			return r, err
		}
		if mode == ModeBlockCut {
			if err := syncFS(dir); err != nil {
				return r, err
			}
			failure, err := cutOnDevice(ctx, self, op, run, i)
			if err != nil {
				return r, fmt.Errorf("point %d (%s): %w", i, name, err)
			}
			if failure != "" {
				r.Failures = append(r.Failures, fmt.Sprintf("point %d (%s): %s", i, name, failure))
			} else if _, err := child(ctx, self, "verify", op, run); err != nil {
				r.Failures = append(r.Failures, fmt.Sprintf("power cut at point %d (%s): %v", i, name, err))
			}
			if err := os.RemoveAll(run); err != nil {
				return r, err
			}
			continue
		}
		_, err := child(ctx, self, "do", op, run, mode, strconv.Itoa(i))
		if err != nil && (mode == ModeIOError || mode == ModeFullDisk) {
			r.Refused++
		}
		switch mode {
		case ModeKill, ModePowerCut:
			var exit *exec.ExitError
			if !errors.As(err, &exit) || !killed(exit) {
				r.Failures = append(r.Failures, fmt.Sprintf("point %d (%s): the child was not killed: %v", i, name, err))
				continue
			}
		case ModeFullDisk:
			if err := os.RemoveAll(filepath.Join(run, fillerName)); err != nil {
				return r, err
			}
		}
		if mode == ModePowerCut {
			images, err := os.ReadDir(filepath.Join(run, imagesDir))
			if err != nil || len(images) == 0 {
				r.Failures = append(r.Failures, fmt.Sprintf("point %d (%s): no disk image: %v", i, name, err))
			}
			for _, img := range images {
				if _, err := child(ctx, self, "verify", op, filepath.Join(run, imagesDir, img.Name())); err != nil {
					r.Failures = append(r.Failures, fmt.Sprintf("power cut at point %d (%s), image %s: %v", i, name, img.Name(), err))
				}
			}
		} else if _, err := child(ctx, self, "verify", op, run); err != nil {
			r.Failures = append(r.Failures, fmt.Sprintf("%s at point %d (%s): %v", mode, i, name, err))
		}
		_ = os.RemoveAll(run)
	}
	if (mode == ModeIOError || mode == ModeFullDisk) && r.Refused == 0 {
		r.Failures = append(r.Failures, "no run of the operation saw the fault: the harness proves nothing")
	}
	return r, nil
}

func killed(exit *exec.ExitError) bool {
	ws, ok := exit.Sys().(syscall.WaitStatus)
	return ok && ws.Signaled() && ws.Signal() == syscall.SIGKILL
}

// child runs one step in a new process and returns its standard output. A non-zero exit is an error
// carrying the child's standard error.
func child(ctx context.Context, self string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, args...) //nolint:gosec // the harness runs its own binary
	cmd.Env = append(os.Environ(), childEnv+"=1")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return out, &childError{exit: exit, stderr: strings.TrimSpace(stderr.String())}
		}
		return out, err
	}
	return out, nil
}

type childError struct {
	exit   *exec.ExitError
	stderr string
}

func (e *childError) Error() string {
	if e.stderr == "" {
		return e.exit.Error()
	}
	return e.stderr
}

func (e *childError) Unwrap() error { return e.exit }

func copyTree(from, to string) error {
	return filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		target := filepath.Join(to, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		b, err := os.ReadFile(path) //nolint:gosec // the harness's own work directory
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, info.Mode().Perm()) //nolint:gosec // the harness's own work directory
	})
}

// OpNames lists the operations, sorted.
func OpNames() []string {
	names := make([]string, 0, len(operations))
	for n := range operations {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
