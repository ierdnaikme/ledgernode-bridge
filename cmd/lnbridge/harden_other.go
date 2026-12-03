//go:build !linux

package main

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// harden sets a zero core-file limit. Bridge runs on Linux; elsewhere, for development, the vault
// process's memory is not protected from other processes of the same user.
func harden(bool) error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return fmt.Errorf("core-file limit: %w", err)
	}
	return nil
}

func programReadable(string) bool { return false }
