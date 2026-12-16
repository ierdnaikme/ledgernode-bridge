package main

import (
	"os"

	"golang.org/x/sys/unix"
)

// syncFS makes everything on dir's file system durable, so a cut loses only what comes after.
func syncFS(dir string) error {
	f, err := os.Open(dir) //nolint:gosec // the harness's own work directory
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return unix.Syncfs(int(f.Fd())) //nolint:gosec // a descriptor fits in an int
}
