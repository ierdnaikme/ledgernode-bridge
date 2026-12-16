package commands

import (
	"crypto/rand"
	"errors"

	"github.com/ierdnaikme/ledgernode-bridge/internal/control"
	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// RecoveryCode is `lnbridge recovery-code [--remove]`: makes, replaces, or removes the recovery
// slot, each with a new root. A new code is shown before the pointer flips so the old one stays
// valid until the owner has saved it (spec/operations.md, section 4; spec/storage.md, section 3).
func RecoveryCode(env Env) control.Command {
	return func(s *control.Session) int {
		args := s.Args()[1:]
		remove := false
		switch {
		case len(args) == 0:
		case len(args) == 1 && args[0] == "--remove":
			remove = true
		default:
			_ = s.Print("usage: lnbridge recovery-code [--remove]\n")
			return statusFailed
		}
		if !env.Root.HasVault() {
			_ = s.Print("Bridge is not set up yet: run lnbridge setup first.\n")
			return statusFailed
		}
		cred, ok := askPassphrase(s, env)
		if !ok {
			return statusFailed
		}
		defer wire.Wipe(cred.Secret)

		var recoveryKey []byte
		if !remove {
			recoveryKey = make([]byte, 32)
			for wire.IsZero(recoveryKey) {
				if _, err := rand.Read(recoveryKey); err != nil {
					return fail(s, "recovery-code", err)
				}
			}
			defer wire.Wipe(recoveryKey)
			code := unlock.RecoveryText(recoveryKey)
			_ = s.Print("Your new recovery code is\n\n    %s\n\n"+
				"Save it somewhere safe now. Bridge shows it this once; the previous recovery code (if any)\n"+
				"keeps working until this one is activated.\n\n", code)
			if _, err := s.Ask("Press Enter to activate it (Ctrl-C cancels): "); err != nil {
				return statusFailed
			}
		}

		env.Life.BeforeRotate(s.Context())
		release, err := env.Life.HoldSyncs("recovery-code")
		if err != nil {
			return fail(s, "recovery-code", err)
		}
		defer release()

		sess, err := vault.Open(s.Context(), env.Root, cred, env.now())
		if err != nil {
			return fail(s, "recovery-code", err)
		}
		change := vault.Change{RecoveryKey: recoveryKey, RemoveRecovery: remove}
		rotErr := sess.Rotate(s.Context(), change, env.now())
		if rotErr != nil {
			if !errors.Is(rotErr, vault.ErrReopen) && !durable.IsCrash(rotErr) {
				_ = sess.Close()
			}
			if durable.IsNoRoom(rotErr) {
				_ = s.Print("There is no room on disk for the rotation. Nothing changed.\n")
				return statusFailed
			}
			if !errors.Is(rotErr, vault.ErrReopen) {
				return fail(s, "recovery-code", rotErr)
			}
		} else if err := sess.Close(); err != nil {
			return fail(s, "recovery-code", err)
		}

		g, _, err := gate.Current(env.Root)
		if err != nil {
			return fail(s, "recovery-code", err)
		}
		if remove {
			_ = s.Print("The recovery code is removed (epoch %d).\n", g.Epoch)
		} else {
			_ = s.Print("The recovery code is active (epoch %d).\n", g.Epoch)
		}
		return statusOK
	}
}
