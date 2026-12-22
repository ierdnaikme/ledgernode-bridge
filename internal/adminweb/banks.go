package adminweb

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gocardless"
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
	Choices      []providerOption // set when more than one provider is set up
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

// providerOption is one provider the connect page offers.
type providerOption struct {
	Value    string
	Label    string
	Selected bool
}

// configured lists the providers whose credentials are stored, Enable Banking first.
func configured(ctx context.Context, set *providers.Set) ([]string, error) {
	var out []string
	eb, err := set.EnableBanking.CredentialStatus(ctx)
	if err != nil {
		return nil, err
	}
	if eb.Configured {
		out = append(out, link.CallbackEnableBanking)
	}
	gc, err := set.GoCardless.CredentialStatus(ctx)
	if err != nil {
		return nil, err
	}
	if gc.Configured {
		out = append(out, link.CallbackGoCardless)
	}
	return out, nil
}

// banksConnectGet asks for the provider when two are set up, then the country, then lists the banks
// the provider offers there.
func (s *Server) banksConnectGet(w http.ResponseWriter, r *http.Request) {
	p := page(r, "banks", "Connect a bank", nil)
	q := r.URL.Query()
	d := connectData{Provider: q.Get("provider"), Country: strings.ToUpper(strings.TrimSpace(q.Get("country"))),
		ConnectionID: q.Get("connection_id")}
	if d.ConnectionID != "" {
		p.Title = "Renew a bank"
	}
	err := s.withProviders(r.Context(), SessionFrom(r.Context()), func(ctx context.Context, _ *vault.Session, set *providers.Set) error {
		offered, err := configured(ctx, set)
		if err != nil {
			return err
		}
		switch {
		case len(offered) == 0:
			d.NoProvider = true
			return nil
		case d.Provider == "" && len(offered) == 1:
			d.Provider = offered[0]
		case d.Provider != "" && !slices.Contains(offered, d.Provider):
			d.Provider = ""
		}
		if len(offered) > 1 {
			for _, o := range offered {
				d.Choices = append(d.Choices, providerOption{Value: o, Label: providerName(o), Selected: o == d.Provider})
			}
		}
		d.ProviderName = providerName(d.Provider)
		if d.Provider == "" || d.Country == "" {
			return nil
		}
		if d.Provider == link.CallbackGoCardless {
			institutions, err := set.GoCardless.Banks(ctx, d.Country)
			if err != nil {
				return err
			}
			for _, i := range institutions {
				d.Banks = append(d.Banks, bankChoice{Value: i.ID, Name: i.Name})
			}
		} else {
			banks, err := set.EnableBanking.Banks(ctx, d.Country)
			if err != nil {
				return err
			}
			for _, b := range banks {
				d.Banks = append(d.Banks, bankChoice{Value: b.Name, Name: b.Name, BusinessOnly: b.BusinessOnly()})
			}
		}
		if len(d.Banks) == 0 {
			p.Notice = d.ProviderName + " lists no banks for that country."
		}
		return nil
	})
	if err != nil {
		p.Error = s.bankTrouble(r, d.Provider, err)
	}
	p.Page = d
	s.renderPage(w, http.StatusOK, "page-banks-connect", p)
}

// started is a provider-neutral authorization start.
type started struct {
	URL       string
	BankName  string
	Renewal   bool
	ExpiresAt time.Time
	Digest    [32]byte
}

// banksConnectPost starts the authorization: the session holds its state and its idle clock stops
// while the bank's page is valid (10 minutes for Enable Banking, 20 for GoCardless), then the browser
// goes on to the bank.
func (s *Server) banksConnectPost(w http.ResponseWriter, r *http.Request) {
	sess := SessionFrom(r.Context())
	d := connectData{Provider: r.PostFormValue("provider"), Country: strings.ToUpper(strings.TrimSpace(r.PostFormValue("country"))),
		ConnectionID: r.PostFormValue("connection_id")}
	if d.Provider != link.CallbackGoCardless {
		d.Provider = link.CallbackEnableBanking
	}
	d.ProviderName = providerName(d.Provider)
	var st started
	err := s.withProviders(r.Context(), sess, func(ctx context.Context, _ *vault.Session, set *providers.Set) error {
		if d.Provider == link.CallbackGoCardless {
			x, err := set.GoCardless.StartAuthorization(ctx, r.PostFormValue("institution_id"), d.Country, d.ConnectionID)
			st = started{URL: x.URL, BankName: x.BankName, Renewal: x.Renewal, ExpiresAt: x.ExpiresAt, Digest: x.StateDigest}
			return err
		}
		x, err := set.EnableBanking.StartAuthorization(ctx, r.PostFormValue("bank_name"), d.Country, d.ConnectionID)
		st = started{URL: x.URL, BankName: x.BankName, Renewal: x.Renewal, ExpiresAt: x.ExpiresAt, Digest: x.StateDigest}
		return err
	})
	if err != nil {
		p := page(r, "banks", "Connect a bank", d)
		p.Error = s.bankTrouble(r, d.Provider, err)
		s.renderPage(w, http.StatusOK, "page-banks-connect", p)
		return
	}
	s.links.hold(st.Digest, sess, d.Provider, st.ExpiresAt)
	sess.Work.PauseIdle(st.ExpiresAt)
	// The browser follows a link rather than a cross-origin redirect: the CSP's form-action 'self'
	// stops a redirect after a form in some browsers.
	p := page(r, "banks", "Continue at your bank", continueData{ProviderName: d.ProviderName, BankName: st.BankName,
		Renewal: st.Renewal, URL: st.URL, ExpiresAt: stamp(st.ExpiresAt), PhoneHost: s.banks.PhoneHost})
	s.renderPage(w, http.StatusOK, "page-banks-continue", p)
}

// bankTrouble says what went wrong with a provider, without its answer's text.
func (s *Server) bankTrouble(r *http.Request, provider string, err error) string {
	name := providerName(provider)
	switch {
	case errors.Is(err, banking.ErrNotConfigured):
		return "Set up " + name + " first."
	case errors.Is(err, eb.ErrUnknownBank), errors.Is(err, gocardless.ErrUnknownBank):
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
	Provider     string // link.CallbackEnableBanking or link.CallbackGoCardless
	Institution  string // GoCardless's institution id, for a renewal
	ProviderName string
	BankName     string
	Country      string
	Expires      string
	Expired      bool
	Attention    []string
	Accounts     []banking.StoredAccount
	LastFetch    string
	FetchFailed  bool   // the last fetch failed, for whatever reason
	Failure      string // why, when it needs nothing from the owner; Attention says it otherwise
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
			v := connView{ID: c.ID, Provider: providerOf(c.Provider), Institution: c.InstitutionID,
				ProviderName: providerName(providerOf(c.Provider)), BankName: c.BankName, Country: c.Country}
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
			v.FetchFailed = c.LastFetchClass != "" && c.LastFetchClass != "ok"
			v.Failure = fetchFailure(c.LastFetchClass, v.ProviderName)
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
	s.renderPage(w, status, "page-banks", p)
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
	case "no_accounts":
		out = append(out, "The last fetch failed: the bank shares no account with Bridge. Renew the connection.")
	case "not_configured":
		out = append(out, "The last fetch failed: "+providerName(providerOf(c.Provider))+" isn't set up in Bridge.")
	}
	if c.NeedsReview > 0 {
		out = append(out, plural(c.NeedsReview, "account")+" couldn't be matched with certainty after a renewal and are not fetched.")
	}
	if c.NoLongerShared > 0 {
		out = append(out, plural(c.NoLongerShared, "account")+" the bank no longer shares are not fetched.")
	}
	return out
}

// fetchFailure says, in words, why a bank's last fetch failed when the owner has nothing to renew or
// set up. It is empty after a fetch that worked, before the first one, and for the classes attention
// explains.
func fetchFailure(class, provider string) string {
	switch class {
	case "", "ok", "consent_expired", "credentials", "bank_not_supported", "no_accounts", "not_configured":
		return ""
	case "bank_unavailable":
		return "The last fetch failed: the bank didn't answer as it should. There is nothing to renew; sync again later."
	case "network":
		return "The last fetch failed: " + provider + " couldn't be reached, or took too long. Sync again later."
	case "rate_limited":
		return "The last fetch failed: the bank or " + provider + " asked Bridge to slow down. Sync again later."
	case "usage_limit":
		return "The last fetch failed: the usage limit of your " + provider + " account is reached."
	case "unsupported_period":
		return "The last fetch failed: the bank refused the dates Bridge asked for."
	case "malformed_response", "response_too_large":
		return "The last fetch failed: Bridge couldn't use the answer it got. Sync again later."
	}
	return "The last fetch didn't finish: it stopped inside Bridge, not at the bank. Sync again later."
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
	s.renderPage(w, http.StatusOK, "page-banks-disconnect", page(r, "banks", "Disconnect "+conn.BankName,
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
	// key is the provider as callbacks name it, provider its name on the page.
	var name, key, provider string
	err := s.withProviders(r.Context(), SessionFrom(r.Context()), func(ctx context.Context, _ *vault.Session, set *providers.Set) error {
		conn, err := findConnection(ctx, set, id)
		if err != nil {
			return err
		}
		key = providerOf(conn.Provider)
		name, provider = conn.BankName, providerName(key)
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
		s.renderPage(w, http.StatusOK, "page-banks-disconnect", p)
	case err != nil:
		s.banksPage(w, r, http.StatusOK, "", s.bankTrouble(r, key, err))
	case anyway:
		s.banksPage(w, r, http.StatusOK, "Removed "+name+" from Bridge. Its consent may still be live: revoke it at the bank.", "")
	default:
		s.banksPage(w, r, http.StatusOK, "Disconnected "+name+": "+provider+" confirmed that its consent is revoked.", "")
	}
}
