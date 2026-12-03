package commands

import (
	"errors"
	"strings"

	"github.com/ierdnaikme/ledgernode-bridge/internal/control"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Rollback is `lnbridge rollback`: points the vault back to the generation kept before an upgrade,
// after a confirmation (spec/operations.md, section 4; spec/storage.md, section 7).
func Rollback(env Env) control.Command {
	return func(s *control.Session) int {
		if len(s.Args()) > 1 {
			_ = s.Print("usage: lnbridge rollback\n")
			return statusFailed
		}
		p, err := env.Root.ReadPointer()
		if errors.Is(err, vaultfs.ErrNoVault) {
			_ = s.Print("Bridge is not set up yet.\n")
			return statusFailed
		}
		if err != nil {
			return fail(s, "rollback", err)
		}
		if p.Keep == "" {
			_ = s.Print("There is no kept generation to roll back to.\n")
			return statusFailed
		}
		_ = s.Print("This will roll back from %s to %s and delete %s.\n"+
			"You will need to pair your phone again after rolling back.\n", p.Current, p.Keep, p.Current)
		answer, err := s.Ask("Type ROLLBACK to confirm: ")
		if err != nil {
			return statusFailed
		}
		if strings.TrimSpace(answer) != "ROLLBACK" {
			_ = s.Print("Nothing changed.\n")
			return statusFailed
		}

		env.Life.BeforeRotate(s.Context())
		release, err := env.Life.HoldSyncs("rollback")
		if err != nil {
			return fail(s, "rollback", err)
		}
		defer release()

		kept, err := vault.Rollback(s.Context(), env.Root)
		if err != nil {
			return fail(s, "rollback", err)
		}
		_ = s.Print("Rolled back to %s. Run lnbridge pair to pair your phone again.\n", kept)
		return statusOK
	}
}

// AcceptCopy is `lnbridge accept-copy`: accepts a vault generation refused by the torn-copy check
// after naming the generation, asking for confirmation and the passphrase, and running SQLite's
// integrity check (spec/storage.md, section 6; spec/operations.md, section 4).
func AcceptCopy(env Env) control.Command {
	return func(s *control.Session) int {
		if len(s.Args()) > 1 {
			_ = s.Print("usage: lnbridge accept-copy\n")
			return statusFailed
		}
		if !env.Root.HasVault() {
			_ = s.Print("Bridge is not set up yet.\n")
			return statusFailed
		}
		gen, err := vault.TornGeneration(env.Root)
		if err != nil {
			return fail(s, "accept-copy", err)
		}
		if gen == "" {
			_ = s.Print("The current vault is not marked as a torn copy.\n")
			return statusOK
		}
		_ = s.Print("Generation %s was refused by the torn-copy check.\n"+
			"A torn database may lose its last changes.\n", gen)
		answer, err := s.Ask("Type ACCEPT to continue: ")
		if err != nil {
			return statusFailed
		}
		if strings.TrimSpace(answer) != "ACCEPT" {
			_ = s.Print("Nothing changed.\n")
			return statusFailed
		}
		cred, ok := askPassphrase(s, env)
		if !ok {
			return statusFailed
		}
		defer wire.Wipe(cred.Secret)

		env.Life.BeforeRotate(s.Context())
		release, err := env.Life.HoldSyncs("accept-copy")
		if err != nil {
			return fail(s, "accept-copy", err)
		}
		defer release()

		accepted, err := vault.AcceptCopy(s.Context(), env.Root, cred)
		if err != nil {
			return fail(s, "accept-copy", err)
		}
		_ = s.Print("Accepted generation %s and wrote a new checksum file.\n", accepted)
		return statusOK
	}
}

// Reset is `lnbridge reset`: deletes everything in /data and /identity after a confirmation
// (spec/operations.md, section 4).
func Reset(env Env) control.Command {
	return func(s *control.Session) int {
		if len(s.Args()) > 1 {
			_ = s.Print("usage: lnbridge reset\n")
			return statusFailed
		}
		_ = s.Print("This will delete the vault, outbox, jobs, bridge key, and revoke markers.\n" +
			"Everything will be lost and cannot be undone.\n")
		answer, err := s.Ask("Type RESET to delete everything: ")
		if err != nil {
			return statusFailed
		}
		if strings.TrimSpace(answer) != "RESET" {
			_ = s.Print("Nothing changed.\n")
			return statusFailed
		}

		env.Life.BeforeRotate(s.Context())
		release, err := env.Life.HoldSyncs("reset")
		if err != nil {
			return fail(s, "reset", err)
		}
		defer release()

		if err := vault.Reset(s.Context(), env.Root); err != nil {
			return fail(s, "reset", err)
		}
		_ = s.Print("Bridge has been reset. Run lnbridge setup to start again.\n")
		return statusOK
	}
}
