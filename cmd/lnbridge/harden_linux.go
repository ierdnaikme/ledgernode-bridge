package main

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// harden sets a zero core-file limit and makes the process undumpable, so that front, which runs as
// the same user, can't open its /proc/<pid>/mem, attach to it, or read it with process_vm_readv. The
// image also installs the program with mode 0111, owned by root: the kernel then starts the process
// undumpable, which closes the moment between exec and this call (spec/operations.md, section 3).
//
// undumpable is false only in a test that shows the protection is needed.
func harden(undumpable bool) error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return fmt.Errorf("core-file limit: %w", err)
	}
	if !undumpable {
		return nil
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("undumpable: %w", err)
	}
	d, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		return fmt.Errorf("undumpable: %w", err)
	}
	if d != 0 {
		return errors.New("undumpable: the process is still dumpable")
	}
	return nil
}

// programReadable reports whether this user can read the program file, which lets the kernel start
// the vault process dumpable until its own call.
func programReadable(path string) bool {
	return unix.Access(path, unix.R_OK) == nil
}
