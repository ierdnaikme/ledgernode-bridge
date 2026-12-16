package adminweb

import (
	"context"
	"errors"
	"net/http"

	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/statusreport"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
)

// phoneData is the phone page: the pairing's ids and its last request. Pairing happens only in a
// terminal on the host, so the page shows the command, never a QR code or a link.
type phoneData struct {
	Phone          string // "paired", "shut-out" or "none"
	RecipientID    string
	SlotID         string
	InstallationID string
	PairedAt       string
	LastRequest    string
	FrontRunning   bool
	RotationOwed   bool
}

func (s *Server) phoneData(r *http.Request) (phoneData, string) {
	var d phoneData
	rep, err := statusreport.Read(s.root, s.control)
	if err != nil {
		s.logf("phone page: %v", err)
		return d, "Bridge couldn't read the pairing. Its log says why."
	}
	d.FrontRunning, d.LastRequest, d.RotationOwed = rep.FrontRunning, ago(rep.LastPhone, s.now()), rep.RotationOwed
	switch rep.Phone {
	case statusreport.NotPaired:
		d.Phone = "none"
		return d, ""
	case statusreport.ShutOut:
		d.Phone, d.RecipientID = "shut-out", rep.Recipient.String()
		return d, ""
	}
	d.Phone, d.RecipientID = "paired", rep.Recipient.String()
	var trouble string
	err = s.withVault(r.Context(), SessionFrom(r.Context()), func(ctx context.Context, v *vault.Session) error {
		p, ok, err := v.Pairing(ctx)
		if err != nil || !ok {
			return err
		}
		d.SlotID, d.InstallationID = p.SlotID.String(), p.InstallationID.String()
		d.PairedAt = p.PairedAt.Format("2006-01-02 15:04 UTC")
		return nil
	})
	if err != nil {
		trouble = s.vaultTrouble(r, err)
	}
	return d, trouble
}

func (s *Server) phoneGet(w http.ResponseWriter, r *http.Request) {
	p := page(r, "phone", "Phone", nil)
	d, trouble := s.phoneData(r)
	p.Page, p.Error = d, trouble
	s.renderPage(w, http.StatusOK, "page-phone", p)
}

// phoneRevokeGet asks for a confirmation. The page runs no script, so the confirmation is a page.
func (s *Server) phoneRevokeGet(w http.ResponseWriter, r *http.Request) {
	d, trouble := s.phoneData(r)
	if d.Phone != "paired" {
		http.Redirect(w, r, "/ui/phone", http.StatusSeeOther)
		return
	}
	p := page(r, "phone", "Revoke the phone", d)
	p.Error = trouble
	s.renderPage(w, http.StatusOK, "page-phone-revoke", p)
}

// phoneRevokePost revokes the pairing as spec/storage.md, section 4, says: the marker first, which
// shuts the phone out at once, then an open of the vault, which removes the token, the slot and the
// pairing's outbox and makes the new root. When the rotation can't finish it stays owed.
func (s *Server) phoneRevokePost(w http.ResponseWriter, r *http.Request) {
	p := page(r, "phone", "Phone", nil)
	rep, err := statusreport.Read(s.root, s.control)
	if err != nil || rep.Phone != statusreport.Paired || rep.Recipient.String() != r.PostFormValue("recipient_id") {
		if err != nil {
			s.logf("revoke: %v", err)
		}
		d, _ := s.phoneData(r)
		p.Page, p.Error = d, "The pairing changed since that page was shown. Nothing was revoked."
		s.renderPage(w, http.StatusConflict, "page-phone", p)
		return
	}
	if _, err := markers.RevokePhone(s.root); err != nil {
		s.logf("revoke: %v", err)
		d, _ := s.phoneData(r)
		p.Page, p.Error = d, "Bridge couldn't write the revoke marker, so the phone is still in. A full disk is the usual cause: make room, or stop the container."
		s.renderPage(w, http.StatusInternalServerError, "page-phone", p)
		return
	}
	var owed error
	err = s.withVault(r.Context(), SessionFrom(r.Context()), func(_ context.Context, v *vault.Session) error {
		owed = v.RotateError()
		return nil
	})
	switch {
	case err != nil && errors.Is(err, vault.ErrBusy):
		p.Notice = "The phone is shut out. A sync or a command has the vault open, so the rest of the revoke follows at the vault's next open."
	case err != nil:
		p.Notice = "The phone is shut out."
		p.Error = s.vaultTrouble(r, err) + " The rest of the revoke follows at the vault's next open."
	case owed != nil:
		p.Notice = "The phone is shut out and its data on Bridge is removed."
		p.Error = "The new root key is owed: Bridge couldn't make it now. Run lnbridge rotate in a terminal on the host."
	default:
		p.Notice = "The phone is shut out, its data on Bridge is removed, and the vault has a new root key."
	}
	d, trouble := s.phoneData(r)
	p.Page = d
	if p.Error == "" {
		p.Error = trouble
	}
	s.renderPage(w, http.StatusOK, "page-phone", p)
}
