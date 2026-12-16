//go:build !linux

package main

import "golang.org/x/sys/unix"

// syncFS makes everything durable; elsewhere than Linux there is no per-file-system sync.
func syncFS(string) error {
	_ = unix.Sync()
	return nil
}
