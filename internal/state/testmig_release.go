//go:build !fakebank

package state

func activeMigrations() []Migration { return compiled }
