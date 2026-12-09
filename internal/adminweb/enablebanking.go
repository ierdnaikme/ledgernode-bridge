package adminweb

import (
	"context"
	"errors"
	"net/http"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
	"github.com/ierdnaikme/ledgernode-bridge/internal/providers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
)

// ebData is the Enable Banking page. Bridge makes the application key in the vault; the page shows
// its public half and the redirect address to paste into Enable Banking's control panel, and takes
// the application id. No private key passes through a page.
type ebData struct {
	Key           *eb.MadeKey
	MadeAt        string
	CallbackURL   string
	ApplicationID string
	Configured    bool
	Check         *eb.CredentialCheck
	Typed         string // an application id typed but refused, to show it again
}

func (s *Server) ebData(ctx context.Context, set *providers.Set) (ebData, error) {
	d := ebData{CallbackURL: s.banks.CallbackBase() + "/eb/callback"}
	key, ok, err := set.EnableBanking.Key(ctx)
	if err != nil {
		return d, err
	}
	if ok {
		d.Key, d.MadeAt = &key, stamp(key.MadeAt)
	}
	status, err := set.EnableBanking.CredentialStatus(ctx)
	if err != nil {
		return d, err
	}
	d.Configured, d.ApplicationID = status.Configured, status.ApplicationID
	return d, nil
}

// ebPage reads the page's data and renders it with the given banners.
func (s *Server) ebPage(w http.ResponseWriter, r *http.Request, status int, notice, problem string, check *eb.CredentialCheck, typed string) {
	p := page(r, "eb", "Enable Banking", nil)
	var d ebData
	err := s.withProviders(r.Context(), SessionFrom(r.Context()), func(ctx context.Context, _ *vault.Session, set *providers.Set) error {
		var err error
		d, err = s.ebData(ctx, set)
		return err
	})
	if err != nil {
		problem = s.vaultTrouble(r, err)
	}
	d.Check, d.Typed = check, typed
	p.Page, p.Notice, p.Error = d, notice, problem
	s.renderPage(w, status, "page-eb", p)
}

func (s *Server) ebGet(w http.ResponseWriter, r *http.Request) {
	s.ebPage(w, r, http.StatusOK, "", "", nil, "")
}

// ebKeyPost makes the key, or replaces it when the confirmation page asked to.
func (s *Server) ebKeyPost(w http.ResponseWriter, r *http.Request) {
	replace := r.PostFormValue("replace") == "yes"
	err := s.withProviders(r.Context(), SessionFrom(r.Context()), func(ctx context.Context, _ *vault.Session, set *providers.Set) error {
		_, err := set.EnableBanking.MakeKey(ctx, replace)
		return err
	})
	switch {
	case errors.Is(err, eb.ErrKeyExists):
		s.ebPage(w, r, http.StatusConflict, "", "A key exists already. Replace it from the button below.", nil, "")
	case err != nil:
		s.ebPage(w, r, http.StatusOK, "", s.vaultTrouble(r, err), nil, "")
	case replace:
		s.ebPage(w, r, http.StatusOK, "Bridge made a new key. The old one no longer works: register the new public key with Enable Banking and type the new application id.", "", nil, "")
	default:
		s.ebPage(w, r, http.StatusOK, "Bridge made the key. Paste its public half into Enable Banking's control panel.", "", nil, "")
	}
}

func (s *Server) ebReplaceGet(w http.ResponseWriter, r *http.Request) {
	s.renderPage(w, http.StatusOK, "page-eb-replace", page(r, "eb", "Replace the Enable Banking key", nil))
}

// ebAppPost stores the application id once Enable Banking accepts it with the key.
func (s *Server) ebAppPost(w http.ResponseWriter, r *http.Request) {
	typed := r.PostFormValue("application_id")
	var check eb.CredentialCheck
	err := s.withProviders(r.Context(), SessionFrom(r.Context()), func(ctx context.Context, _ *vault.Session, set *providers.Set) error {
		var err error
		check, err = set.EnableBanking.SetApplicationID(ctx, typed)
		return err
	})
	if err != nil {
		s.ebPage(w, r, http.StatusOK, "", s.ebTrouble(r, err), nil, typed)
		return
	}
	s.ebPage(w, r, http.StatusOK, "Enable Banking accepted the application id.", "", &check, "")
}

// ebCheckPost asks Enable Banking again whether the stored application works.
func (s *Server) ebCheckPost(w http.ResponseWriter, r *http.Request) {
	var check eb.CredentialCheck
	err := s.withProviders(r.Context(), SessionFrom(r.Context()), func(ctx context.Context, _ *vault.Session, set *providers.Set) error {
		var err error
		check, err = set.EnableBanking.VerifyCredentials(ctx)
		return err
	})
	if err != nil {
		s.ebPage(w, r, http.StatusOK, "", s.ebTrouble(r, err), nil, "")
		return
	}
	s.ebPage(w, r, http.StatusOK, "Enable Banking accepts the application.", "", &check, "")
}

// ebTrouble says what went wrong with Enable Banking in words, without its answer's text.
func (s *Server) ebTrouble(r *http.Request, err error) string {
	switch {
	case errors.Is(err, eb.ErrInvalidApplicationID):
		return "That isn't an application id. Copy it from Enable Banking's control panel."
	case errors.Is(err, eb.ErrNoKey):
		return "Make the key first."
	case errors.Is(err, banking.ErrInvalidCredential):
		return "Enable Banking refused this application id with this key. Check that the application is active and holds the public key shown here."
	case errors.Is(err, banking.ErrNotConfigured):
		return "Type the application id first."
	case banking.IsProviderFailure(err):
		s.logf("enable banking: %s", banking.FailureClass(err))
		return "Enable Banking couldn't be reached or answered with an error. Try again later."
	}
	return s.vaultTrouble(r, err)
}
