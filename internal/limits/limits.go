package limits

import (
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
)

// The rows of spec/api.md, section 6. Failed unlock requests per challenge are counted by the vault
// process, which holds the challenge.
const (
	StrangersPerMinute   = 30  // requests without a valid token, per client address
	TokenPerMinute       = 120 // requests with a valid token, per token
	PairingFailures      = 10  // failed pairing requests a minute, per client address
	SignInFailures       = 5   // failed admin sign-ins a minute, per client address; never a lockout
	AdminConnections     = 16  // admin connections handed to a vault process at once, on 8788 and 8789
	AdminStartsPerMinute = 6   // vault processes started for the admin page
)

// maxTokens bounds the token counter. Bridge serves one phone; a replaced phone's token lingers a
// minute at most.
const maxTokens = 16

// Limits are front's counts.
type Limits struct {
	Strangers *Counter // requests without a valid token, by client
	Tokens    *Counter // requests with a valid token, by token
	Pairing   *Counter // failed pairing requests, by client
	SignIns   *Counter // failed admin sign-ins, by client
	starts    *Counter // vault processes started for the admin page

	mu    sync.Mutex
	conns int // admin connections the running vault process holds
}

// New returns empty limits. now nil uses time.Now.
func New(now func() time.Time) *Limits {
	return &Limits{
		Strangers: NewCounter(StrangersPerMinute, time.Minute, MaxKeys, now),
		Tokens:    NewCounter(TokenPerMinute, time.Minute, maxTokens, now),
		Pairing:   NewCounter(PairingFailures, time.Minute, MaxKeys, now),
		SignIns:   NewCounter(SignInFailures, time.Minute, MaxKeys, now),
		starts:    NewCounter(AdminStartsPerMinute, time.Minute, 1, now),
	}
}

// TokenKey says whether a request carries a token the gate lists, and a key naming that token.
type TokenKey func(r *http.Request) (key string, valid bool)

// PhoneGate is the gatekeeper of 8787: a request with a valid token counts against that token, any
// other against its client address. So strangers can't use up the phone's share.
func (l *Limits) PhoneGate(token TokenKey) front.Gatekeeper {
	return func(w http.ResponseWriter, r *http.Request, client string) bool {
		c, key := l.Strangers, client
		if token != nil {
			if k, ok := token(r); ok {
				c, key = l.Tokens, k
			}
		}
		ok, wait := c.Allow(key)
		if !ok {
			TooMany(w, wait)
		}
		return ok
	}
}

// TooMany answers 429 rate_limited with Retry-After.
func TooMany(w http.ResponseWriter, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(RetryAfter(wait)))
	front.WriteError(w, api.RateLimited)
}

// AdmitAdmin decides whether one more admin connection may go to the vault process: at most 16 held
// at once, and at most 6 processes started a minute for the page. starting says that no process runs,
// so this connection would start one. On success the connection counts until AdminClosed, AdminUndo
// or AdminProcessEnded.
func (l *Limits) AdmitAdmin(starting bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conns >= AdminConnections {
		return &front.Refused{RetryAfter: 5 * time.Second}
	}
	if starting {
		if ok, wait := l.starts.Allow(""); !ok {
			return &front.Refused{RetryAfter: wait}
		}
	}
	l.conns++
	return nil
}

// AdminUndo gives back a connection that was admitted and then not handed over.
func (l *Limits) AdminUndo() { l.AdminClosed() }

// AdminClosed records that the vault process has closed one admin connection.
func (l *Limits) AdminClosed() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conns > 0 {
		l.conns--
	}
}

// AdminProcessEnded records that the vault process ended, and every connection it held with it.
func (l *Limits) AdminProcessEnded() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.conns = 0
}

// AdminHeld is how many admin connections the vault process holds.
func (l *Limits) AdminHeld() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.conns
}
