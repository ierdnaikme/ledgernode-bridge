package commands

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"

	"github.com/ierdnaikme/ledgernode-bridge/internal/control"
	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// ResetPassphrase is `lnbridge reset-passphrase`: sets a new passphrase (with a new salt and a new
// root) using either the current passphrase or the recovery code (spec/operations.md, section 4).
func ResetPassphrase(env Env) control.Command {
	return func(s *control.Session) int {
		if len(s.Args()) > 1 {
			_ = s.Print("usage: lnbridge reset-passphrase\n")
			return statusFailed
		}
		if !env.Root.HasVault() {
			_ = s.Print("Bridge is not set up yet: run lnbridge setup first.\n")
			return statusFailed
		}
		cred, ok := askPassphraseOrRecovery(s, env)
		if !ok {
			return statusFailed
		}
		defer wire.Wipe(cred.Secret)

		newPass, ok := askNewPassphrase(s)
		if !ok {
			return statusFailed
		}
		defer wire.Wipe(newPass)

		env.Life.BeforeRotate(s.Context())
		releaseSyncs, err := env.Life.HoldSyncs("reset-passphrase")
		if err != nil {
			return fail(s, "reset-passphrase", err)
		}
		defer releaseSyncs()

		sess, err := vault.Open(s.Context(), env.Root, cred, env.now())
		if err != nil {
			if errors.Is(err, vault.ErrWrongCredential) {
				_ = s.Print("That passphrase or recovery code opens nothing.\n")
				return statusFailed
			}
			return fail(s, "reset-passphrase", err)
		}

		releaseArgon, err := env.Life.Argon2(s.Context(), vaultproc.FromTerminal)
		if err != nil {
			_ = sess.Close()
			return fail(s, "reset-passphrase", err)
		}
		rotErr := sess.Rotate(s.Context(), vault.Change{Passphrase: newPass}, env.now())
		releaseArgon()
		if rotErr != nil {
			if !errors.Is(rotErr, vault.ErrReopen) && !durable.IsCrash(rotErr) {
				_ = sess.Close()
			}
			if durable.IsNoRoom(rotErr) {
				_ = s.Print("There is no room on disk for the rotation. Nothing changed.\n")
				return statusFailed
			}
			if !errors.Is(rotErr, vault.ErrReopen) {
				return fail(s, "reset-passphrase", rotErr)
			}
		} else if err := sess.Close(); err != nil {
			return fail(s, "reset-passphrase", err)
		}

		g, _, err := gate.Current(env.Root)
		if err != nil {
			return fail(s, "reset-passphrase", err)
		}
		_ = s.Print("The passphrase is changed (epoch %d).\n", g.Epoch)
		return statusOK
	}
}

func askPassphraseOrRecovery(s *control.Session, env Env) (vault.Credential, bool) {
	secret, err := s.AskSecret("Current passphrase or recovery code: ")
	if err != nil {
		return vault.Credential{}, false
	}
	if key, err := unlock.ParseRecovery(string(secret)); err == nil {
		wire.Wipe(key)
		return vault.Credential{Kind: unlock.KindRecovery, Secret: secret}, true
	}
	defer wire.Wipe(secret)
	release, err := env.Life.Argon2(s.Context(), vaultproc.FromTerminal)
	if err != nil {
		return vault.Credential{}, false
	}
	cred, err := vault.PreparePassphrase(env.Root, secret)
	release()
	if errors.Is(err, vault.ErrWrongCredential) {
		_ = s.Print("That passphrase or recovery code opens nothing.\n")
		return vault.Credential{}, false
	}
	if err != nil {
		fail(s, "reset-passphrase", err)
		return vault.Credential{}, false
	}
	return cred, true
}

func askNewPassphrase(s *control.Session) ([]byte, bool) {
	chosen, err := s.AskSecret("New passphrase (leave empty to generate one): ")
	if err != nil {
		return nil, false
	}
	if len(chosen) == 0 {
		random := make([]byte, 15)
		if _, err := rand.Read(random); err != nil {
			fail(s, "reset-passphrase", err)
			return nil, false
		}
		text, err := unlock.GeneratedPassphrase(random)
		wire.Wipe(random)
		if err != nil {
			fail(s, "reset-passphrase", err)
			return nil, false
		}
		pass := []byte(text)
		_ = s.Print("Your new passphrase is\n\n    %s\n\nSave it in your password manager now.\n\n", pass)
		if !typedBack(s, pass) {
			wire.Wipe(pass)
			_ = s.Print("Nothing changed.\n")
			return nil, false
		}
		return pass, true
	}
	if err := unlock.CheckChosenPassphrase(string(chosen)); err != nil {
		wire.Wipe(chosen)
		_ = s.Print("Passphrase must be 16 to 128 printable ASCII characters with no leading or trailing space.\n")
		return nil, false
	}
	confirm, err := s.AskSecret("Confirm new passphrase: ")
	if err != nil {
		wire.Wipe(chosen)
		return nil, false
	}
	same := subtle.ConstantTimeCompare(chosen, confirm) == 1
	wire.Wipe(confirm)
	if !same {
		wire.Wipe(chosen)
		_ = s.Print("The passphrases do not match. Nothing changed.\n")
		return nil, false
	}
	return chosen, true
}
