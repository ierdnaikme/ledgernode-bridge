package commands

import (
	"errors"

	"github.com/ierdnaikme/ledgernode-bridge/internal/control"
	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Rotate is `lnbridge rotate`: it asks for the passphrase and finishes an owed root rotation
// (spec/operations.md, section 4; spec/storage.md, section 3).
func Rotate(env Env) control.Command {
	return func(s *control.Session) int {
		if len(s.Args()) > 1 {
			_ = s.Print("usage: lnbridge rotate\n")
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

		owedBefore, err := vault.RotationOwedOnDisk(env.Root)
		if err != nil {
			return fail(s, "rotate", err)
		}
		gBefore, _, err := gate.Current(env.Root)
		if err != nil {
			return fail(s, "rotate", err)
		}

		// Stop any running sync and keep new ones out while the vault opens and rotates.
		env.Life.BeforeRotate(s.Context())
		release, err := env.Life.HoldSyncs("rotate")
		if err != nil {
			return fail(s, "rotate", err)
		}
		defer release()

		sess, err := vault.Open(s.Context(), env.Root, cred, env.now())
		if err != nil {
			if errors.Is(err, vault.ErrReopen) {
				// The pointer moved to the new generation before an error; check disk state.
				if gAfter, _, gerr := gate.Current(env.Root); gerr == nil && gAfter.Epoch > gBefore.Epoch {
					_ = s.Print("Rotation finished (epoch %d).\n", gAfter.Epoch)
					return statusOK
				}
			}
			return fail(s, "rotate", err)
		}
		rotErr := sess.RotateError()
		closeErr := sess.Close()
		if rotErr != nil {
			if durable.IsNoRoom(rotErr) {
				_ = s.Print("There is no room on disk for the rotation. Make room, then run rotate again.\n")
				return statusFailed
			}
			return fail(s, "rotate", rotErr)
		}
		if closeErr != nil {
			return fail(s, "rotate", closeErr)
		}
		gAfter, _, err := gate.Current(env.Root)
		if err != nil {
			return fail(s, "rotate", err)
		}
		if gAfter.Epoch > gBefore.Epoch || owedBefore {
			_ = s.Print("Rotation finished (epoch %d).\n", gAfter.Epoch)
			return statusOK
		}
		_ = s.Print("No rotation is owed (epoch %d).\n", gAfter.Epoch)
		return statusOK
	}
}
