package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// The block-device power cut. The work directory sits on a file system whose block device can be
// told to drop every write from now on (dm-flakey with drop_writes). The child runs the operation
// and stops after the chosen event (a sync, rename, delete or new file, by Bridge or by SQLite), as
// the modelled power cut does. The driver then makes the device drop writes, kills the child,
// unmounts, lets the device write again and mounts it: what is on the device is what a power cut at
// that moment leaves, as the real file system and its journal wrote it. A second child checks it.
//
// The device is driven by a command given with -device, called with one argument:
//
//	drop     start dropping every write (without freezing the file system, which would sync it)
//	remount  unmount, stop dropping writes, mount again at the same place
//
// scripts/crashcheck-devices.sh sets the devices up and provides the command.

// ModeBlockCut cuts the power on a real block device.
const ModeBlockCut = "blockcut"

// deviceCommand is the -device command, split into words.
var deviceCommand []string

// cutFD is the child's descriptor on which it tells the driver it has reached the cut.
const cutFD = 3

// handCutToDevice runs in the child at the chosen event: it tells the driver and waits to be killed.
func handCutToDevice(event string) {
	f := os.NewFile(cutFD, "cut")
	if f == nil {
		os.Exit(3)
	}
	if _, err := fmt.Fprintf(f, "cut %s\n", event); err != nil {
		os.Exit(3)
	}
	// A sleeping goroutine, not an empty select, so the runtime never ends the process as deadlocked.
	time.Sleep(10 * time.Minute)
	os.Exit(3)
}

// device runs the -device command with one action.
func device(ctx context.Context, action string) error {
	if len(deviceCommand) == 0 {
		return errors.New("blockcut needs -device")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, deviceCommand[0], append(deviceCommand[1:], action)...) //nolint:gosec // the operator's own command
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("device %s: %w: %s", action, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// cutOnDevice runs the operation in run until event at, then cuts the power under it. It returns a
// failure of the operation's run, or an error when the harness itself could not go on.
func cutOnDevice(ctx context.Context, self, op, run string, at int) (failure string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	pr, pw, err := os.Pipe()
	if err != nil {
		return "", err
	}
	defer func() { _ = pr.Close() }()
	cmd := exec.CommandContext(ctx, self, "do", op, run, ModeBlockCut, strconv.Itoa(at)) //nolint:gosec // the harness runs its own binary
	cmd.Env = append(os.Environ(), childEnv+"=1")
	cmd.ExtraFiles = []*os.File{pw} // descriptor 3 in the child
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		_ = pw.Close()
		return "", err
	}
	_ = pw.Close()
	line := make(chan string, 1)
	go func() {
		s, _ := bufio.NewReader(pr).ReadString('\n')
		line <- strings.TrimSpace(s)
	}()
	select {
	case l := <-line:
		if !strings.HasPrefix(l, "cut ") {
			werr := cmd.Wait()
			return fmt.Sprintf("the cut was never reached: %v: %s", werr, strings.TrimSpace(stderr.String())), nil
		}
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return "the child did not reach the cut in time", nil
	}
	// Drop first, then kill: closing the files of a killed process may start writes of its own.
	if err := device(context.WithoutCancel(ctx), "drop"); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return "", err
	}
	_ = cmd.Process.Kill()
	werr := cmd.Wait()
	if err := device(context.WithoutCancel(ctx), "remount"); err != nil {
		return "", err
	}
	var exit *exec.ExitError
	if !errors.As(werr, &exit) || !killed(exit) {
		return fmt.Sprintf("the child was not killed at the cut: %v", werr), nil
	}
	return "", nil
}
