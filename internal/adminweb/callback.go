package adminweb

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gocardless"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/providers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
)

// callbackVaultWait is how long a callback's completion waits for the vault's lock: a sync that
// joined the session may hold it, and the bank's code stays good for a while.
const callbackVaultWait = 2 * time.Minute

// HandleCallback is the vaultproc.Server handler for link.KindBankCallback. A state counts only while
// the admin session that started it holds it; it is taken once, and the provider is finished in the
// background with that session's credential. The answer is the same whatever the state. It runs on
// the server's receiving goroutine, so it never blocks.
func (s *Server) HandleCallback(m link.Message) link.Message {
	ack := link.Message{Kind: link.KindBankCallback}
	cb, err := link.DecodeCallback(m.Body)
	if err != nil {
		return ack
	}
	digest, ok := stateDigest(cb)
	if !ok {
		return ack
	}
	sess, ok := s.links.take(cb.Provider, digest, s.now())
	if !ok {
		return ack
	}
	sess.finishing(1)
	s.completions.Go(func() {
		defer sess.finishing(-1)
		s.complete(sess, cb)
	})
	return ack
}

// stateDigest is the digest a provider's state is held under.
func stateDigest(cb link.Callback) ([32]byte, bool) {
	switch cb.Provider {
	case link.CallbackEnableBanking:
		return eb.StateDigest(cb.State)
	case link.CallbackGoCardless:
		return gocardless.StateDigest(cb.State)
	}
	return [32]byte{}, false
}

// finished is a provider-neutral authorization result.
type finished struct {
	BankName string
	Accounts int
	Added    int
	Matched  int
}

// complete finishes an authorization and leaves the session a line saying how it went. The idle
// clock runs again: the owner is back from the bank, unless another link the session started is
// still out, whose bank the owner may be at.
func (s *Server) complete(sess *Session, cb link.Callback) {
	defer func() {
		sess.Work.ResumeIdle()
		if until, ok := s.links.heldUntil(sess, s.now()); ok {
			sess.Work.PauseIdle(until)
		}
	}()
	var result finished
	err := s.withProvidersWaiting(sess.Work.Context(), callbackVaultWait, sess, func(ctx context.Context, _ *vault.Session, set *providers.Set) error {
		if cb.Provider == link.CallbackGoCardless {
			// GoCardless's own completion keeps a reserve inside its 25 seconds for the page; here the
			// page is already answered, so the reserve is only spare time.
			r, err := set.GoCardless.CompleteAuthorization(ctx, cb.State)
			result = finished{BankName: r.BankName, Accounts: r.Accounts, Added: r.Added, Matched: r.Matched}
			return err
		}
		r, err := set.EnableBanking.CompleteAuthorization(ctx, cb.State, cb.Code)
		result = finished{BankName: r.BankName, Accounts: r.Accounts, Added: r.Added, Matched: r.Matched}
		return err
	})
	sess.note(s.completionNote(cb.Provider, result, err))
}

func (s *Server) completionNote(provider string, r finished, err error) string {
	switch {
	case err == nil:
		what := "Connected"
		if r.Matched > 0 && r.Added == 0 {
			what = "Renewed"
		}
		return fmt.Sprintf("%s %s: %s shared.", what, r.BankName, plural(r.Accounts, "account"))
	case errors.Is(err, eb.ErrInvalidAuthorization), errors.Is(err, gocardless.ErrInvalidAuthorization),
		errors.Is(err, gocardless.ErrNotLinked):
		return "A bank sent you back without finishing the login, so nothing was connected. Connect it again, and confirm in this browser rather than in the bank's app."
	case errors.Is(err, banking.ErrNoAccounts):
		return "The bank shared no account, so nothing was connected. Connect it again and choose the accounts to share."
	case errors.Is(err, vault.ErrBusy):
		return "A bank answered while the vault was busy for too long, so nothing was connected. Connect it again."
	case errors.Is(err, vaultproc.ErrIdle), errors.Is(err, vaultproc.ErrDeadline), errors.Is(err, context.Canceled):
		return "Your session ended before the bank's connection was finished. Connect it again."
	case banking.IsProviderFailure(err):
		s.logf("bank callback: %s", banking.FailureClass(err))
		return providerName(provider) + " couldn't finish the connection. Try again later."
	}
	s.logf("bank callback: %v", err)
	return "Bridge couldn't finish the connection. Its log says why."
}
