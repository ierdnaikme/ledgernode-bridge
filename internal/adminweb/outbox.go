package adminweb

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/outbox"
	"github.com/ierdnaikme/ledgernode-bridge/internal/statusreport"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
)

// outboxData is the outbox page: what waits for the phone and what keeps rows or builds back. It
// shows no row's content (spec/threat-boundary.md: no page shows a transaction).
type outboxData struct {
	Read         bool // the vault was read
	Waiting      []waitingView
	LastSettled  string
	LeftOut      []outbox.LeftOutAccount
	RowsLeftOut  []outbox.LeftOutRows
	BuildsPaused *outbox.Paused
	RotationOwed bool
}

type waitingView struct {
	ID       string
	State    string
	Created  string
	LastAck  string
	VoidAt   string
	Batches  int
	Acked    int
	Rows     int
	Size     string
	Building bool
}

func (s *Server) outboxGet(w http.ResponseWriter, r *http.Request) {
	p := page(r, "outbox", "Outbox", nil)
	var d outboxData
	err := s.withVault(r.Context(), SessionFrom(r.Context()), func(ctx context.Context, v *vault.Session) error {
		sum, err := outbox.ReadSummary(ctx, v.DB().DB)
		if err != nil {
			return err
		}
		d.Read = true
		for _, w := range sum.Waiting {
			view := waitingView{ID: w.ID.String(), State: w.State, Created: stamp(w.CreatedAt), VoidAt: stamp(w.VoidAt),
				Building: w.State == "building", Batches: len(w.Batches)}
			if w.LastAckAt != nil {
				view.LastAck = stamp(*w.LastAckAt)
			}
			var size int64
			for _, b := range w.Batches {
				size += b.Size
				view.Rows += b.Rows
				if b.Acked {
					view.Acked++
				}
			}
			view.Size = byteSize(size)
			d.Waiting = append(d.Waiting, view)
		}
		if sum.LastSettled != nil {
			d.LastSettled = stamp(*sum.LastSettled)
		}
		d.LeftOut, d.RowsLeftOut, d.BuildsPaused = sum.LeftOut, sum.RowsLeftOut, sum.BuildsPaused
		return nil
	})
	if err != nil {
		p.Error = s.vaultTrouble(r, err)
	}
	if rep, err := statusreport.Read(s.root, s.control); err == nil {
		d.RotationOwed = rep.RotationOwed
	}
	p.Page = d
	s.renderPage(w, http.StatusOK, "page-outbox", p)
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

// byteSize writes a size in the unit that reads best.
func byteSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}
