package commands

import (
	"errors"
	"strings"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
	"github.com/ierdnaikme/ledgernode-bridge/internal/control"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gocardless"
	"github.com/ierdnaikme/ledgernode-bridge/internal/providers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// GoCardless is `lnbridge gocardless` (spec/operations.md, section 4): the passphrase first, then
// the secret ID, then the secret key without echo. GoCardless checks the pair before anything is
// stored; the vault keeps it. No page takes these secrets, so they never pass through an ingress.
func GoCardless(env Env) control.Command {
	return func(s *control.Session) int {
		if len(s.Args()) > 1 {
			_ = s.Print("usage: lnbridge gocardless\n")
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
		id, err := s.Ask("GoCardless secret ID: ")
		if err != nil {
			return statusFailed
		}
		key, err := s.AskSecret("GoCardless secret key: ")
		if err != nil {
			return statusFailed
		}
		defer wire.Wipe(key)
		_ = s.Print("Checking the secrets with GoCardless...\n")

		sess, err := vault.Open(s.Context(), env.Root, cred, env.now())
		if err != nil {
			return fail(s, "gocardless", err)
		}
		set, err := providers.New(sess.DB().DB, env.Providers)
		if err == nil {
			_, err = set.GoCardless.InstallCredentials(s.Context(), strings.TrimSpace(id), string(key))
			set.Close()
		}
		if cerr := sess.Close(); err == nil && cerr != nil {
			return fail(s, "gocardless", cerr)
		}
		switch {
		case err == nil:
			_ = s.Print("GoCardless accepted the secrets, and the vault keeps them. Connect banks on the admin page.\n")
			return statusOK
		case errors.Is(err, gocardless.ErrInvalidSecretID), errors.Is(err, gocardless.ErrInvalidSecretKey):
			_ = s.Print("That isn't a GoCardless secret ID and key. Copy them from GoCardless's user secrets page. Nothing was stored.\n")
		case errors.Is(err, banking.ErrInvalidCredential):
			_ = s.Print("GoCardless refused these secrets. Nothing was stored.\n")
		case banking.IsProviderFailure(err):
			_ = s.Print("GoCardless couldn't be reached (%s). Nothing was stored; try again later.\n", banking.FailureClass(err))
		default:
			return fail(s, "gocardless", err)
		}
		return statusFailed
	}
}
