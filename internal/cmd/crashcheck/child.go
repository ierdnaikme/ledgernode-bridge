package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

const (
	stateFile  = "harness.json"
	fillerName = "filler"
)

var errInjected = errors.New("crashcheck: injected I/O error")

// childMain runs one step: prepare, do or verify. It exits 0 when the step succeeded.
func childMain(args []string) int {
	if err := childStep(args); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func childStep(args []string) error {
	if len(args) < 3 {
		return errors.New("child: want a step, an operation and a directory")
	}
	step, name, dir := args[0], args[1], args[2]
	op, ok := operations[name]
	if !ok {
		return fmt.Errorf("child: unknown operation %q", name)
	}
	if op.upgrade {
		// The vault is made by the binary before the upgrade; the operation and the check run in the
		// upgraded one, as after an image update.
		if err := setUpgraded(step != "prepare"); err != nil {
			return err
		}
	}
	ctx := context.Background()
	h := &harness{dir: dir, root: vaultfs.Root{Data: filepath.Join(dir, "data"), Identity: filepath.Join(dir, "identity")},
		now: time.Unix(1_800_000_000, 0)}
	switch step {
	case "prepare":
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := op.prepare(ctx, h); err != nil {
			return fmt.Errorf("prepare: %w", err)
		}
		return h.save()
	case "do":
		if len(args) != 5 {
			return errors.New("child: do wants a mode and a point")
		}
		if err := h.load(); err != nil {
			return err
		}
		at, err := strconv.Atoi(args[4])
		if err != nil {
			return err
		}
		switch args[3] {
		case ModePowerCut, "listpower", ModeBlockCut, "listblock":
			cut := at
			if args[3] == "listpower" || args[3] == "listblock" {
				cut = -1
			}
			var onCut func(string)
			if args[3] == ModeBlockCut || args[3] == "listblock" {
				onCut = handCutToDevice
			}
			restore, err := startPowerModel(dir, []string{h.root.Data, h.root.Identity}, cut, onCut)
			if err != nil {
				return err
			}
			err = op.run(ctx, h)
			restore()
			if args[3] == ModePowerCut || args[3] == ModeBlockCut {
				return fmt.Errorf("the power was never cut: %w", err)
			}
			if err != nil {
				return fmt.Errorf("undisturbed run: %w", err)
			}
			b, err := model.eventList()
			if err != nil {
				return err
			}
			_, err = os.Stdout.Write(b)
			return err
		}
		if at == beforeStart && args[3] == ModeFullDisk {
			fill(filepath.Join(dir, fillerName))
		}
		var points []string
		restore := durable.SetHooks(durable.Hooks{Point: func(p string) error {
			n := len(points)
			points = append(points, p)
			if n != at {
				return nil
			}
			switch args[3] {
			case ModeKill:
				_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
				select {} // the signal ends the process
			case ModeIOError:
				return errInjected
			case ModeFullDisk:
				fill(filepath.Join(dir, fillerName))
			}
			return nil
		}})
		err = op.run(ctx, h)
		restore()
		if args[3] == "list" {
			if err != nil {
				return fmt.Errorf("undisturbed run: %w", err)
			}
			return json.NewEncoder(os.Stdout).Encode(points)
		}
		return err
	case "verify":
		if err := h.load(); err != nil {
			return err
		}
		return h.verify(ctx, op)
	}
	return fmt.Errorf("child: unknown step %q", step)
}

// fill uses up the file system under dir: its blocks, with one file written until the file system
// refuses for want of room, and then its inodes, with empty files, since a marker needs no block.
func fill(dir string) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(dir, "blocks"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // the harness's own work directory
	if err != nil {
		return
	}
	chunk := make([]byte, 1<<20)
	for len(chunk) > 0 {
		if _, err := f.Write(chunk); err != nil {
			if !durable.IsNoRoom(err) {
				break
			}
			chunk = chunk[:len(chunk)/2]
		}
	}
	_ = f.Sync()
	_ = f.Close()
	for i := 0; i < maxFillerFiles; i++ {
		e, err := os.OpenFile(filepath.Join(dir, "inode-"+strconv.Itoa(i)), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // the harness's own work directory
		if err != nil {
			return
		}
		_ = e.Close()
	}
}

// maxFillerFiles bounds the inode filling on a file system with more inodes than expected.
const maxFillerFiles = 100_000

// beforeStart is the point number of a full-disk run that fills the disk before the operation starts.
const beforeStart = -2
