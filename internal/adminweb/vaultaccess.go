package adminweb

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/providers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// vaultWait is how long a page waits for the vault's lock. A sync holds it for its whole run, so a
// page says so rather than wait it out.
const vaultWait = 3 * time.Second

// errSessionEnded is a page action whose session ended while it ran.
var errSessionEnded = errors.New("adminweb: the session has ended")

// withVault opens the vault with the session's credential for one action and closes it after: an
// admin session keeps no vault open between requests. ctx should be the request's.
func (s *Server) withVault(ctx context.Context, sess *Session, fn func(ctx context.Context, v *vault.Session) error) error {
	return s.withVaultWaiting(ctx, vaultWait, sess, fn)
}

// withVaultWaiting is withVault that waits up to wait for the vault's lock.
func (s *Server) withVaultWaiting(ctx context.Context, wait time.Duration, sess *Session, fn func(ctx context.Context, v *vault.Session) error) error {
	secret, ok := sess.credential()
	if !ok {
		return errSessionEnded
	}
	defer wire.Wipe(secret)
	cred := vault.Credential{Kind: unlock.KindPassphrase, Secret: secret, Derived: true}
	v, err := vault.OpenWithin(ctx, wait, s.root, cred, s.now())
	if err != nil {
		return err
	}
	if err := v.RotateError(); err != nil {
		s.logf("admin page: the owed rotation didn't finish: %v", err)
	}
	fnErr := fn(ctx, v)
	if err := v.Close(); err != nil && fnErr == nil {
		fnErr = err
	}
	return fnErr
}

// vaultTrouble is what a page says when withVault failed, and logs the cause.
func (s *Server) vaultTrouble(r *http.Request, err error) string {
	switch {
	case errors.Is(err, vault.ErrBusy):
		return "A sync or a terminal command has the vault open. Try again in a minute."
	case errors.Is(err, errSessionEnded):
		return "Your session has ended. Sign in again."
	case durable.IsNoRoom(err) || errors.Is(err, durable.ErrNoRoom):
		s.logf("admin page %s: %v", r.URL.Path, err)
		return "The disk is full. Make room, then try again."
	default:
		s.logf("admin page %s: %v", r.URL.Path, err)
		return "Bridge couldn't open the vault. Its log says why."
	}
}

// withProviders is withVault with the bank providers' services built on the open vault.
func (s *Server) withProviders(ctx context.Context, sess *Session, fn func(ctx context.Context, v *vault.Session, p *providers.Set) error) error {
	return s.withProvidersWaiting(ctx, vaultWait, sess, fn)
}

// withProvidersWaiting is withProviders that waits up to wait for the vault's lock.
func (s *Server) withProvidersWaiting(ctx context.Context, wait time.Duration, sess *Session, fn func(ctx context.Context, v *vault.Session, p *providers.Set) error) error {
	return s.withVaultWaiting(ctx, wait, sess, func(ctx context.Context, v *vault.Session) error {
		set, err := providers.New(v.DB().DB, s.banks)
		if err != nil {
			return err
		}
		defer set.Close()
		return fn(ctx, v, set)
	})
}
