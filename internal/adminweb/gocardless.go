package adminweb

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
	"github.com/ierdnaikme/ledgernode-bridge/internal/providers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
)

// The GoCardless page shows whether the secrets are stored and when they were last checked, and
// checks or destroys them. It has no field for them: they are typed only in a terminal, with
// `lnbridge gocardless`, so they never pass through an ingress.

// gcCheckedSetting records the last check: its time and whether GoCardless accepted the secrets.
const gcCheckedSetting = "gocardless_last_check"

type gcData struct {
	Configured  bool
	SecretID    string
	InstalledAt string
	CheckedAt   string
	CheckedOK   bool
}

func readGCCheck(ctx context.Context, v *vault.Session) (time.Time, bool, bool) {
	var value string
	if err := v.DB().QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, gcCheckedSetting).Scan(&value); err != nil {
		return time.Time{}, false, false
	}
	at, ok, found := strings.Cut(value, " ")
	unix, err := strconv.ParseInt(at, 10, 64)
	if !found || err != nil {
		return time.Time{}, false, false
	}
	return time.Unix(unix, 0).UTC(), ok == "ok", true
}

func writeGCCheck(ctx context.Context, v *vault.Session, now time.Time, ok bool) error {
	result := "failed"
	if ok {
		result = "ok"
	}
	_, err := v.DB().ExecContext(ctx, `INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		gcCheckedSetting, strconv.FormatInt(now.Unix(), 10)+" "+result, now.Unix())
	return err
}

func (s *Server) gcPage(w http.ResponseWriter, r *http.Request, notice, problem string) {
	p := page(r, "gc", "GoCardless", nil)
	var d gcData
	err := s.withProviders(r.Context(), SessionFrom(r.Context()), func(ctx context.Context, v *vault.Session, set *providers.Set) error {
		st, err := set.GoCardless.CredentialStatus(ctx)
		if err != nil {
			return err
		}
		d.Configured, d.SecretID = st.Configured, maskSecretID(st.SecretID)
		if st.Configured {
			d.InstalledAt = stamp(st.InstalledAt)
			if at, ok, found := readGCCheck(ctx, v); found {
				d.CheckedAt, d.CheckedOK = stamp(at), ok
			}
		}
		return nil
	})
	if err != nil {
		problem = s.vaultTrouble(r, err)
	}
	p.Page, p.Notice, p.Error = d, notice, problem
	s.renderPage(w, http.StatusOK, "page-gc", p)
}

func (s *Server) gcGet(w http.ResponseWriter, r *http.Request) { s.gcPage(w, r, "", "") }

// gcCheckPost asks GoCardless whether the stored secrets still work, and records the answer.
func (s *Server) gcCheckPost(w http.ResponseWriter, r *http.Request) {
	var checkErr error
	err := s.withProviders(r.Context(), SessionFrom(r.Context()), func(ctx context.Context, v *vault.Session, set *providers.Set) error {
		_, checkErr = set.GoCardless.VerifyCredentials(ctx)
		if errors.Is(checkErr, banking.ErrNotConfigured) {
			return nil
		}
		if checkErr != nil && !errors.Is(checkErr, banking.ErrInvalidCredential) {
			return nil // unreachable: no verdict on the secrets themselves
		}
		return writeGCCheck(ctx, v, s.now(), checkErr == nil)
	})
	switch {
	case err != nil:
		s.gcPage(w, r, "", s.vaultTrouble(r, err))
	case checkErr == nil:
		s.gcPage(w, r, "GoCardless accepts the secrets.", "")
	case errors.Is(checkErr, banking.ErrNotConfigured):
		s.gcPage(w, r, "", "No secrets are stored.")
	case errors.Is(checkErr, banking.ErrInvalidCredential):
		s.gcPage(w, r, "", "GoCardless refused the stored secrets. Add new ones with lnbridge gocardless in a terminal on the host.")
	default:
		s.gcPage(w, r, "", s.bankTrouble(r, "gocardless", checkErr))
	}
}

func (s *Server) gcDestroyGet(w http.ResponseWriter, r *http.Request) {
	s.renderPage(w, http.StatusOK, "page-gc-destroy", page(r, "gc", "Delete the GoCardless secrets", nil))
}

// gcDestroyPost deletes the stored secrets. Connections through GoCardless stay, and fail until new
// secrets are added.
func (s *Server) gcDestroyPost(w http.ResponseWriter, r *http.Request) {
	err := s.withProviders(r.Context(), SessionFrom(r.Context()), func(ctx context.Context, _ *vault.Session, set *providers.Set) error {
		return set.GoCardless.DestroyCredentials(ctx)
	})
	if err != nil {
		s.gcPage(w, r, "", s.vaultTrouble(r, err))
		return
	}
	s.gcPage(w, r, "The GoCardless secrets are deleted from the vault.", "")
}

// maskSecretID shows the end of the secret ID, enough to tell which one is stored. The ID is half of
// the credential that reads bank data at GoCardless (spec/threat-boundary.md, section 2), so the page
// never shows it whole.
func maskSecretID(id string) string {
	const shown = 4
	if len(id) <= 2*shown {
		return "…"
	}
	return "…" + id[len(id)-shown:]
}
