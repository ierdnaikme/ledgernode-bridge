package adminweb

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/providers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
)

// bankChoice is one bank of a provider's catalog.
type bankChoice struct {
	Value        string // what the form posts
	Name         string
	BusinessOnly bool
}

type connectData struct {
	Provider     string
	ProviderName string
	Country      string
	ConnectionID string // set when renewing
	Banks        []bankChoice
	NoProvider   bool
}

type continueData struct {
	ProviderName string
	BankName     string
	Renewal      bool
	URL          string
	ExpiresAt    string
	PhoneHost    string
}

func providerName(provider string) string {
	if provider == link.CallbackGoCardless {
		return "GoCardless"
	}
	return "Enable Banking"
}

// banksConnectGet asks for the country, then lists the banks the provider offers there.
func (s *Server) banksConnectGet(w http.ResponseWriter, r *http.Request) {
	p := page(r, "banks", "Connect a bank", nil)
	q := r.URL.Query()
	d := connectData{Provider: link.CallbackEnableBanking, Country: strings.ToUpper(strings.TrimSpace(q.Get("country"))),
		ConnectionID: q.Get("connection_id")}
	d.ProviderName = providerName(d.Provider)
	if d.ConnectionID != "" {
		p.Title = "Renew a bank"
	}
	status := http.StatusOK
	err := s.withProviders(r.Context(), SessionFrom(r.Context()), func(ctx context.Context, _ *vault.Session, set *providers.Set) error {
		st, err := set.EnableBanking.CredentialStatus(ctx)
		if err != nil {
			return err
		}
		if !st.Configured {
			d.NoProvider = true
			return nil
		}
		if d.Country == "" {
			return nil
		}
		banks, err := set.EnableBanking.Banks(ctx, d.Country)
		if err != nil {
			return err
		}
		for _, b := range banks {
			d.Banks = append(d.Banks, bankChoice{Value: b.Name, Name: b.Name, BusinessOnly: b.BusinessOnly()})
		}
		if len(d.Banks) == 0 {
			p.Notice = "Enable Banking lists no banks for that country."
		}
		return nil
	})
	if err != nil {
		p.Error, status = s.bankTrouble(r, d.Provider, err), http.StatusOK
	}
	p.Page = d
	renderPage(w, status, "page-banks-connect", p)
}

// banksConnectPost starts the authorization: the session holds its state and its idle clock stops
// while the bank's page is valid, then the browser goes on to the bank.
func (s *Server) banksConnectPost(w http.ResponseWriter, r *http.Request) {
	sess := SessionFrom(r.Context())
	d := connectData{Provider: link.CallbackEnableBanking, Country: strings.ToUpper(strings.TrimSpace(r.PostFormValue("country"))),
		ConnectionID: r.PostFormValue("connection_id")}
	d.ProviderName = providerName(d.Provider)
	var start eb.AuthorizationStart
	err := s.withProviders(r.Context(), sess, func(ctx context.Context, _ *vault.Session, set *providers.Set) error {
		var err error
		start, err = set.EnableBanking.StartAuthorization(ctx, r.PostFormValue("bank_name"), d.Country, d.ConnectionID)
		return err
	})
	if err != nil {
		p := page(r, "banks", "Connect a bank", d)
		p.Error = s.bankTrouble(r, d.Provider, err)
		renderPage(w, http.StatusOK, "page-banks-connect", p)
		return
	}
	s.links.hold(start.StateDigest, sess, d.Provider, start.ExpiresAt)
	sess.Work.PauseIdle(start.ExpiresAt)
	// The browser follows a link rather than a cross-origin redirect: the CSP's form-action 'self'
	// stops a redirect after a form in some browsers.
	p := page(r, "banks", "Continue at your bank", continueData{ProviderName: d.ProviderName, BankName: start.BankName,
		Renewal: start.Renewal, URL: start.URL, ExpiresAt: stamp(start.ExpiresAt), PhoneHost: s.banks.PhoneHost})
	renderPage(w, http.StatusOK, "page-banks-continue", p)
}

// bankTrouble says what went wrong with a provider, without its answer's text.
func (s *Server) bankTrouble(r *http.Request, provider string, err error) string {
	name := providerName(provider)
	switch {
	case errors.Is(err, banking.ErrNotConfigured):
		return "Set up " + name + " first."
	case errors.Is(err, eb.ErrUnknownBank):
		return "That bank is not in " + name + "'s list for that country."
	case errors.Is(err, banking.ErrConnectionNotFound):
		return "That connection no longer exists, or belongs to another bank."
	case errors.Is(err, banking.ErrBankRejectedAccess):
		return "That bank doesn't offer the access Bridge asks for. Business-only banks are marked in the list."
	case errors.Is(err, banking.ErrInvalidCredential):
		return name + " refused Bridge's credentials. Check them on the " + name + " page."
	case errors.Is(err, banking.ErrUsageLimit):
		return name + " says its free usage limit is reached."
	case banking.IsProviderFailure(err):
		s.logf("%s: %s", provider, banking.FailureClass(err))
		return name + " couldn't be reached or answered with an error. Try again later."
	}
	return s.vaultTrouble(r, err)
}

type banksData struct {
	Notes     []string
	Finishing int
}

// banksGet is the banks page: what finished since the last visit, and the way to connect a bank.
func (s *Server) banksGet(w http.ResponseWriter, r *http.Request) {
	p := page(r, "banks", "Banks", nil)
	notes, finishing := SessionFrom(r.Context()).takeNotes()
	p.Page = banksData{Notes: notes, Finishing: finishing}
	renderPage(w, http.StatusOK, "page-banks", p)
}
