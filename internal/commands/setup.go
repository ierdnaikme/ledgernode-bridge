// Package commands holds the terminal commands that run in the vault process (spec/operations.md,
// section 4). Each is a control.Command: it talks to the owner's terminal through the control
// session and ends when the session's context does.
package commands

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/control"
	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/pairing"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/providers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Exit statuses of the commands here.
const (
	statusOK     = 0
	statusFailed = 1
)

// typeBackTries is how often setup lets the owner type the passphrase back before it gives up.
const typeBackTries = 3

// Env is what the commands need from the vault process.
type Env struct {
	Root vaultfs.Root
	Life *vaultproc.Life
	// Pairing is the window `pair` opens; PhoneHost is the phone API's name the QR carries.
	Pairing   *pairing.Window
	PhoneHost string
	// Container is the core's container name, for the hints commands print.
	Container string
	// Providers configures the bank providers' services, for `gocardless`.
	Providers providers.Config
	Now       func() time.Time
}

func (e Env) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e Env) container() string {
	if e.Container == "" {
		return front.DefaultName
	}
	return e.Container
}

// Setup is `lnbridge setup`: it creates the vault, only while there is none. It shows a generated
// passphrase once and asks for it back before it creates anything, so a passphrase nobody saved never
// locks a vault.
func Setup(env Env) control.Command {
	return func(s *control.Session) int {
		if len(s.Args()) != 1 {
			_ = s.Print("usage: lnbridge setup\n")
			return statusFailed
		}
		if env.Root.HasVault() {
			_ = s.Print("Bridge is set up already: setup works only while there is no vault.\n")
			return statusFailed
		}
		random := make([]byte, 15)
		if _, err := rand.Read(random); err != nil {
			return fail(s, "setup", err)
		}
		text, err := unlock.GeneratedPassphrase(random)
		wire.Wipe(random)
		if err != nil {
			return fail(s, "setup", err)
		}
		passphrase := []byte(text)
		defer wire.Wipe(passphrase)
		_ = s.Print("Your passphrase is\n\n    %s\n\n"+
			"Save it in your password manager now. Bridge shows it this once and keeps no copy: without it,\n"+
			"or a recovery code, nobody can open the vault. You sign in to the admin page with it.\n\n", passphrase)
		if !typedBack(s, passphrase) {
			_ = s.Print("Nothing was created. Run setup again for a new passphrase.\n")
			return statusFailed
		}

		release, err := env.Life.Argon2(s.Context(), vaultproc.FromTerminal)
		if err != nil {
			return fail(s, "setup", err)
		}
		_ = s.Print("Creating the vault...\n")
		_, err = vault.Setup(s.Context(), env.Root, passphrase, env.now())
		release()
		if errors.Is(err, vault.ErrExists) {
			_ = s.Print("Bridge is set up already: setup works only while there is no vault.\n")
			return statusFailed
		}
		if err != nil {
			return fail(s, "setup", err)
		}
		_ = s.Print("The vault is created. Sign in on the admin page with your passphrase, and pair your\n"+
			"phone with: docker exec -it %s lnbridge pair\n", env.container())
		return statusOK
	}
}

// typedBack asks for the passphrase without echo until it is typed exactly, a few times at most.
func typedBack(s *control.Session, passphrase []byte) bool {
	for range typeBackTries {
		typed, err := s.AskSecret("Type the passphrase to confirm you saved it: ")
		if err != nil {
			return false
		}
		same := subtle.ConstantTimeCompare(typed, passphrase) == 1
		wire.Wipe(typed)
		if same {
			return true
		}
		_ = s.Print("That is not the passphrase shown above. Copy it exactly, hyphens included.\n")
	}
	return false
}

// fail tells the terminal that a command failed, and why, unless the terminal ended it.
func fail(s *control.Session, name string, err error) int {
	if s.Context().Err() == nil {
		_ = s.Print("%s failed: %v\n", name, err)
	}
	return statusFailed
}
