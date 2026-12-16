// Package pairing is the vault process's side of POST /v1/pair/complete (spec/pairing.md, sections 1
// and 5): the window that `lnbridge pair` opens. The pairing secret lives here, in the vault process's
// memory only, while the command shows its QR. Front passes each pairing request over the link; a
// request that fails a check doesn't use the secret up, and the first that passes closes the window
// and goes to the command, which stores the pairing and answers it.
package pairing

import (
	"errors"
	"sync"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/pair"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Messages between front and the vault process about pairing.
const (
	// KindComplete: front passes a pairing request's body. The answer is one of the kinds below,
	// vaultproc.KindBusy (409 bridge_busy) or vaultproc.KindError (500).
	KindComplete = "pair-complete"
	KindAnswer   = "pair-answer"   // 200; the body is the signed pairing answer
	KindNotOpen  = "pair-not-open" // 404 pairing_not_open
	KindInvalid  = "pair-invalid"  // 400 invalid_request
	KindRefused  = "pair-refused"  // 401 pairing_refused
	KindNoRoom   = "pair-no-room"  // 507 insufficient_storage

	// Notices from the vault process: a window opened or closed. Front reads no pairing body while
	// none is open.
	KindOpened = "pair-opened"
	KindClosed = "pair-closed"
)

// ErrOpen refuses a second window while one is open.
var ErrOpen = errors.New("pairing: a pairing is open already")

// Front is the vault process's end of the link (vaultproc.Server).
type Front interface {
	Notify(kind string, body []byte) error
	Reply(id uint64, m link.Message)
}

// Window holds at most one open pairing.
type Window struct {
	life  *vaultproc.Life
	front Front
	now   func() time.Time

	mu       sync.Mutex
	qr       *pair.QR
	until    time.Time
	requests chan *Request
}

// NewWindow returns a closed window. now nil uses time.Now.
func NewWindow(life *vaultproc.Life, front Front, now func() time.Time) *Window {
	if now == nil {
		now = time.Now
	}
	return &Window{life: life, front: front, now: now}
}

// Request is a pairing request that passed the checks of spec/pairing.md, section 5. The command
// answers it exactly once with Answer, and new syncs wait until then.
type Request struct {
	Phone pair.Phone
	Body  []byte // the exact request body

	front   Front
	id      uint64
	release func()
	once    sync.Once
}

// Answer sends front the answer to the request and lets syncs in again.
func (r *Request) Answer(m link.Message) {
	r.once.Do(func() {
		r.front.Reply(r.id, m)
		r.release()
	})
}

// Open opens the window for a QR until a time. The QR's secret is the window's from now on: it is
// wiped when the window closes. The returned channel yields the one request that passes.
func (w *Window) Open(qr pair.QR, until time.Time) (<-chan *Request, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.qr != nil {
		return nil, ErrOpen
	}
	w.qr, w.until = &qr, until
	w.requests = make(chan *Request, 1)
	if w.front != nil {
		_ = w.front.Notify(KindOpened, nil)
	}
	return w.requests, nil
}

// Close closes the window and wipes the secret. A request that passed but was not taken yet is
// answered with an error: nothing was stored for it.
func (w *Window) Close() {
	w.mu.Lock()
	w.closeLocked()
	requests := w.requests
	w.requests = nil
	w.mu.Unlock()
	if requests == nil {
		return
	}
	select {
	case r := <-requests:
		r.Answer(link.Message{Kind: vaultproc.KindError, Body: []byte("the pairing ended")})
	default:
	}
}

// closeLocked forgets the QR and tells front that no body is read any more.
func (w *Window) closeLocked() {
	if w.qr == nil {
		return
	}
	wire.Wipe(w.qr.Secret)
	w.qr = nil
	if w.front != nil {
		_ = w.front.Notify(KindClosed, nil)
	}
}

// Handle answers front's KindComplete. It runs on the server's receiving goroutine: the checks are
// quick, and the storing is the command's.
func (w *Window) Handle(m link.Message) link.Message {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.qr != nil && !w.now().Before(w.until) {
		w.closeLocked()
	}
	if w.qr == nil {
		return link.Message{Kind: KindNotOpen}
	}
	phone, err := pair.CheckRequest(*w.qr, m.Body)
	switch {
	case errors.Is(err, pair.ErrInvalid):
		return link.Message{Kind: KindInvalid}
	case err != nil:
		return link.Message{Kind: KindRefused}
	}
	// The request passed. A running sync must end first: the phone may send it again, since the
	// secret is not used up.
	release, err := w.life.HoldSyncs("pair")
	if err != nil {
		return link.Message{Kind: vaultproc.KindBusy}
	}
	w.closeLocked()
	w.requests <- &Request{Phone: phone, Body: append([]byte(nil), m.Body...), front: w.front, id: m.ID, release: release}
	return vaultproc.Later
}
