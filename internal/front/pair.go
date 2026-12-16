package front

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/pairing"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
)

// FailureCounter counts failed requests per client (limits.Counter).
type FailureCounter interface {
	Blocked(key string) (bool, time.Duration)
	Add(key string)
}

// Pairing is front's side of POST /v1/pair/complete (spec/pairing.md, section 5). The secret is in the
// vault process; front knows only whether a pairing is open, from the vault process's notices, and
// reads no body while none is. It passes each request on without starting a process, and counts the
// refused ones per client.
type Pairing struct {
	Vault    Caller
	Failures FailureCounter
	Log      *log.Logger

	open atomic.Bool
}

// OnMessage takes the vault process's notices about pairing, and says whether the message was one.
func (p *Pairing) OnMessage(m link.Message) bool {
	switch m.Kind {
	case pairing.KindOpened:
		p.open.Store(true)
	case pairing.KindClosed:
		p.open.Store(false)
	default:
		return false
	}
	return true
}

// VaultEnded closes the pairing: the process that held the secret is gone.
func (p *Pairing) VaultEnded() { p.open.Store(false) }

// Open reports whether a pairing is open.
func (p *Pairing) Open() bool { return p.open.Load() }

// Before runs before the body is read: no pairing open is 404 pairing_not_open, and a client with too
// many failed requests this minute is 429.
func (p *Pairing) Before(w http.ResponseWriter, r *http.Request) bool {
	if !p.open.Load() {
		WriteError(w, api.PairingNotOpen)
		return false
	}
	if p.Failures != nil {
		if blocked, wait := p.Failures.Blocked(Client(r)); blocked {
			w.Header().Set("Retry-After", strconv.Itoa(max(int((wait+time.Second-1)/time.Second), 1)))
			WriteError(w, api.RateLimited)
			return false
		}
	}
	return true
}

// Handler passes the request to the vault process and answers with what it says.
func (p *Pairing) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m, err := p.Vault.Call(r.Context(), link.Message{Kind: pairing.KindComplete, Body: Body(r)}, false)
		if errors.Is(err, vaultproc.ErrNotRunning) {
			WriteError(w, api.PairingNotOpen)
			return
		}
		if err != nil {
			p.logf("pairing: %v", err)
			WriteError(w, api.Unavailable)
			return
		}
		switch m.Kind {
		case pairing.KindAnswer:
			writeJSON(w, http.StatusOK, m.Body)
		case pairing.KindNotOpen:
			WriteError(w, api.PairingNotOpen)
		case pairing.KindInvalid, pairing.KindRefused:
			if p.Failures != nil {
				p.Failures.Add(Client(r))
			}
			code := api.InvalidRequest
			if m.Kind == pairing.KindRefused {
				code = api.PairingRefused
			}
			WriteError(w, code)
		case vaultproc.KindBusy:
			WriteError(w, api.BridgeBusy)
		case pairing.KindNoRoom:
			WriteError(w, api.InsufficientStorage)
		default:
			p.logf("pairing: the vault process answered %q: %s", m.Kind, m.Body)
			WriteError(w, api.InternalError)
		}
	})
}

func (p *Pairing) logf(format string, a ...any) {
	if p.Log != nil {
		p.Log.Printf(format, a...)
	}
}
