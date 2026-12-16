// Package statusreport reads what `lnbridge status` and the admin page's status page show, without a
// key and without starting a vault process (spec/operations.md, section 6).
package statusreport

import (
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/control"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// QuietPhoneAPI is how long the phone API may go without a request through the ingress before the
// report says the ingress may be down. With `cloudflared` at `fatal` its own log no longer says.
const QuietPhoneAPI = 72 * time.Hour

// Phone is the state of the pairing.
type Phone int

// The states of the pairing.
const (
	NotPaired Phone = iota
	Paired
	ShutOut
)

// Report is the keyless status of an installation.
type Report struct {
	SetUp   bool
	Epoch   uint64
	Keeping bool // a previous generation is kept after an upgrade

	Phone          Phone
	Recipient      wire.UUID // the pairing's recipient id, when one is paired or shut out
	MarkersMissing bool      // shut out because the markers directory is gone

	RotationOwed bool
	BuildsPaused bool
	RowsLeftOut  bool

	FrontRunning bool
	LastPhone    *time.Time // the last request on 8787 through the ingress
	LastAdmin    *time.Time // the last request on 8788 through the ingress
}

// Read reads the report from the volumes and from front's status socket in controlDir.
func Read(root vaultfs.Root, controlDir string) (Report, error) {
	var r Report
	if root.HasVault() {
		g, p, err := gate.Current(root)
		if err != nil {
			return r, err
		}
		r.SetUp, r.Epoch, r.Keeping = true, g.Epoch, p.Keep != ""
		if g.Pairing != nil {
			r.Recipient = g.Pairing.RecipientID
			switch {
			case !markers.HasDir(root, g.ConnectorID):
				r.Phone, r.MarkersMissing = ShutOut, true
			case markers.Refused(root, g.ConnectorID, g.Pairing.RecipientID):
				r.Phone = ShutOut
			default:
				r.Phone = Paired
			}
		}
		owed, err := vault.RotationOwedOnDisk(root)
		if err != nil {
			return r, err
		}
		r.RotationOwed, r.BuildsPaused, r.RowsLeftOut = owed, g.BuildsPaused, g.RowsLeftOut
	}
	st, running, err := control.ReadStatus(controlDir)
	if err != nil {
		return r, err
	}
	r.FrontRunning, r.LastPhone, r.LastAdmin = running, st.Phone, st.Admin
	return r, nil
}

// IngressMayBeDown reports whether a paired phone's API has been quiet long enough that the ingress
// may be down: no request through it for QuietPhoneAPI, or none at all since front started.
func (r Report) IngressMayBeDown(now time.Time) bool {
	if !r.FrontRunning || r.Phone != Paired {
		return false
	}
	return r.LastPhone == nil || now.Sub(*r.LastPhone) >= QuietPhoneAPI
}
