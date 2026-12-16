package adminweb

import (
	"net/http"
	"strconv"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/statusreport"
)

// statusData is the status page: what `lnbridge status` says, read without opening the vault
// (spec/operations.md, section 6).
type statusData struct {
	Epoch        uint64
	Keeping      bool
	Phone        string // "paired", "shut-out" or "none"
	Recipient    string
	RotationOwed bool
	BuildsPaused bool
	RowsLeftOut  bool

	FrontRunning bool
	LastPhone    string
	LastAdmin    string
	IngressDown  bool
	QuietDays    int

	AccessUnconfirmed bool   // cloudflare, and the owner hasn't said Access guards the admin name
	AdminHost         string // the name Access must guard
	GoCardlessSandbox bool   // LNB_GOCARDLESS_SANDBOX=1: the synthetic bank can be connected
}

// statusPage is the page a signed-in admin lands on.
func (s *Server) statusPage(w http.ResponseWriter, r *http.Request) {
	p := page(r, "status", "Status", nil)
	rep, err := statusreport.Read(s.root, s.control)
	if err != nil {
		s.logf("status page: %v", err)
		p.Error = "Bridge couldn't read its status. Its log says why."
		s.renderPage(w, http.StatusOK, "page-status", p)
		return
	}
	now := s.now()
	d := statusData{
		Epoch:        rep.Epoch,
		Keeping:      rep.Keeping,
		RotationOwed: rep.RotationOwed,
		BuildsPaused: rep.BuildsPaused,
		RowsLeftOut:  rep.RowsLeftOut,
		FrontRunning: rep.FrontRunning,
		LastPhone:    ago(rep.LastPhone, now),
		LastAdmin:    ago(rep.LastAdmin, now),
		IngressDown:  rep.IngressMayBeDown(now),
		QuietDays:    int(statusreport.QuietPhoneAPI / (24 * time.Hour)),

		AccessUnconfirmed: s.settings.AccessUnconfirmed(),
		AdminHost:         s.settings.AdminHost,
		GoCardlessSandbox: s.settings.GoCardlessSandbox,
	}
	switch rep.Phone {
	case statusreport.Paired:
		d.Phone, d.Recipient = "paired", rep.Recipient.String()
	case statusreport.ShutOut:
		d.Phone, d.Recipient = "shut-out", rep.Recipient.String()
	default:
		d.Phone = "none"
	}
	p.Page = d
	s.renderPage(w, http.StatusOK, "page-status", p)
}

// ago says when a time was, in words, with the UTC time beside it.
func ago(t *time.Time, now time.Time) string {
	if t == nil || t.IsZero() {
		return "none since Bridge started"
	}
	d := now.Sub(*t)
	stamp := t.UTC().Format("2006-01-02 15:04 UTC")
	switch {
	case d < time.Minute:
		return "just now (" + stamp + ")"
	case d < time.Hour:
		return plural(int(d/time.Minute), "minute") + " ago (" + stamp + ")"
	case d < 48*time.Hour:
		return plural(int(d/time.Hour), "hour") + " ago (" + stamp + ")"
	default:
		return plural(int(d/(24*time.Hour)), "day") + " ago (" + stamp + ")"
	}
}

func plural(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return strconv.Itoa(n) + " " + unit + "s"
}
