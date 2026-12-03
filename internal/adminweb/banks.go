package adminweb

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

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

// expiringSoon is how close a consent's end must be for the banks page to ask for a renewal. Some
// banks grant a single day, so every connection shows its end; this only adds the warning.
const expiringSoon = 7 * 24 * time.Hour

type connView struct {
	ID           string
	ProviderName string
	BankName     string
	Country      string
	Expires      string
	Expired      bool
	Attention    []string
	Accounts     []banking.StoredAccount
	LastFetch    string
	Disconnected string // when, for a disconnected connection
	Revoked      bool   // the provider confirmed the revocation
}

type banksData struct {
	Notes        []string
	Finishing    int
	Connections  []connView
	Disconnected []connView
}

// banksGet is the banks page: what finished since the last visit, every connection with its
// accounts, its consent's end and what needs attention, and the way to connect a bank.
func (s *Server) banksGet(w http.ResponseWriter, r *http.Request) {
	s.banksPage(w, r, http.StatusOK, "", "")
}

func (s *Server) banksPage(w http.ResponseWriter, r *http.Request, status int, notice, problem string) {
	p := page(r, "banks", "Banks", nil)
	notes, finishing := SessionFrom(r.Context()).takeNotes()
	d := banksData{Notes: notes, Finishing: finishing}
	err := s.withProviders(r.Context(), SessionFrom(r.Context()), func(ctx context.Context, _ *vault.Session, set *providers.Set) error {
		conns, err := set.Lifecycle.Connections(ctx)
		if err != nil {
			return err
		}
		now := s.now()
		for _, c := range conns {
			v := connView{ID: c.ID, ProviderName: providerName(providerOf(c.Provider)), BankName: c.BankName, Country: c.Country}
			if c.DisconnectedAt != nil {
				v.Disconnected, v.Revoked = stamp(*c.DisconnectedAt), c.RevocationConfirmed
				d.Disconnected = append(d.Disconnected, v)
				continue
			}
			if v.Accounts, err = set.Lifecycle.Accounts(ctx, c.ID); err != nil {
				return err
			}
			if c.LastFetchAt != nil {
				v.LastFetch = stamp(*c.LastFetchAt)
			}
			v.Attention = attention(c, now)
			v.Expires = "unknown"
			if c.ValidUntil != nil {
				v.Expires, v.Expired = stamp(*c.ValidUntil), !c.ValidUntil.After(now)
			}
			d.Connections = append(d.Connections, v)
		}
		return nil
	})
	if err != nil {
		problem = s.vaultTrouble(r, err)
	}
	p.Page, p.Notice, p.Error = d, notice, problem
	renderPage(w, status, "page-banks", p)
}

// providerOf maps a stored provider name to the callback's.
func providerOf(stored string) string {
	if stored == "gocardless" {
		return link.CallbackGoCardless
	}
	return link.CallbackEnableBanking
}

// attention says, in words, what a connection needs from the owner.
func attention(c banking.Connection, now time.Time) []string {
	var out []string
	switch {
	case c.ValidUntil != nil && !c.ValidUntil.After(now):
		out = append(out, "The bank's consent has ended. Renew it, or Bridge can't fetch from this bank.")
	case c.ValidUntil != nil && c.ValidUntil.Sub(now) < expiringSoon:
		out = append(out, "The bank's consent ends on "+stamp(*c.ValidUntil)+". Renew it before then.")
	}
	switch c.LastFetchClass {
	case "consent_expired", "credentials":
		out = append(out, "The last fetch was refused: the bank wants you to log in again. Renew the connection.")
	case "bank_not_supported":
		out = append(out, "The last fetch was refused: the bank no longer gives Bridge access. Renew the connection.")
	}
	if c.NeedsReview > 0 {
		out = append(out, plural(c.NeedsReview, "account")+" couldn't be matched with certainty after a renewal and are not fetched.")
	}
	if c.NoLongerShared > 0 {
		out = append(out, plural(c.NoLongerShared, "account")+" the bank no longer shares are not fetched.")
	}
	return out
}

// banksDisconnectGet asks for a confirmation.
func (s *Server) banksDisconnectGet(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("connection_id")
	var conn *banking.Connection
	err := s.withProviders(r.Context(), SessionFrom(r.Context()), func(ctx context.Context, _ *vault.Session, set *providers.Set) error {
		var err error
		conn, err = findConnection(ctx, set, id)
		return err
	})
	if err != nil || conn == nil || conn.DisconnectedAt != nil {
		http.Redirect(w, r, "/ui/banks", http.StatusSeeOther)
		return
	}
	renderPage(w, http.StatusOK, "page-banks-disconnect", page(r, "banks", "Disconnect "+conn.BankName,
		connView{ID: conn.ID, BankName: conn.BankName, ProviderName: providerName(providerOf(conn.Provider))}))
}

func findConnection(ctx context.Context, set *providers.Set, id string) (*banking.Connection, error) {
	conns, err := set.Lifecycle.Connections(ctx)
	if err != nil {
		return nil, err
	}
	for i := range conns {
		if conns[i].ID == id {
			return &conns[i], nil
		}
	}
	return nil, banking.ErrConnectionNotFound
}

// banksDisconnectPost revokes the consent at the provider and disconnects locally once the provider
// confirmed. When it didn't, the connection stays; "anyway" removes it from Bridge regardless.
func (s *Server) banksDisconnectPost(w http.ResponseWriter, r *http.Request) {
	id, anyway := r.PostFormValue("connection_id"), r.PostFormValue("anyway") == "yes"
	var name, provider string
	err := s.withProviders(r.Context(), SessionFrom(r.Context()), func(ctx context.Context, _ *vault.Session, set *providers.Set) error {
		conn, err := findConnection(ctx, set, id)
		if err != nil {
			return err
		}
		name, provider = conn.BankName, providerName(providerOf(conn.Provider))
		if anyway {
			_, err = set.Lifecycle.Disconnect(ctx, id)
		} else {
			_, err = set.Lifecycle.DisconnectConfirmed(ctx, id)
		}
		return err
	})
	switch {
	case errors.Is(err, banking.ErrRevocationUnconfirmed):
		p := page(r, "banks", "Disconnect "+name, connView{ID: id, BankName: name, ProviderName: provider})
		p.Error = provider + " didn't confirm that " + name + "'s consent is revoked, so the connection stays. Try again later. If the bank can't revoke it, revoke the consent at the bank, then remove the connection from Bridge anyway."
		renderPage(w, http.StatusOK, "page-banks-disconnect", p)
	case err != nil:
		s.banksPage(w, r, http.StatusOK, "", s.bankTrouble(r, link.CallbackEnableBanking, err))
	case anyway:
		s.banksPage(w, r, http.StatusOK, "Removed "+name+" from Bridge. Its consent may still be live: revoke it at the bank.", "")
	default:
		s.banksPage(w, r, http.StatusOK, "Disconnected "+name+": "+provider+" confirmed that its consent is revoked.", "")
	}
}
