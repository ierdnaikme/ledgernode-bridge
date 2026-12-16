package adminweb

import (
	"sync"
	"time"
)

// A bank link is an authorization the owner started from the page: its state is good only while the
// admin session that started it is open (spec/api.md, section 7). The session holds it here, in the
// vault process's memory, by the state's digest; a process that exits forgets it.

// heldLink is one started authorization.
type heldLink struct {
	sess     *Session
	provider string
	expires  time.Time
}

// bankLinks holds the started authorizations of every open session.
type bankLinks struct {
	mu sync.Mutex
	m  map[[32]byte]heldLink
}

func newBankLinks() *bankLinks { return &bankLinks{m: map[[32]byte]heldLink{}} }

// hold records an authorization the session started.
func (b *bankLinks) hold(digest [32]byte, sess *Session, provider string, expires time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.m[digest] = heldLink{sess: sess, provider: provider, expires: expires}
}

// take returns the session that holds a state, once: a state is spent by its first callback. A state
// that expired, belongs to another provider, or whose session ended is no state.
func (b *bankLinks) take(provider string, digest [32]byte, now time.Time) (*Session, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for d, l := range b.m {
		if !now.Before(l.expires) || ended(l.sess) {
			delete(b.m, d)
		}
	}
	l, ok := b.m[digest]
	if !ok || l.provider != provider {
		return nil, false
	}
	delete(b.m, digest)
	return l.sess, true
}

// heldUntil returns when the latest link the session still holds expires, if it holds any.
func (b *bankLinks) heldUntil(sess *Session, now time.Time) (time.Time, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var until time.Time
	for _, l := range b.m {
		if l.sess == sess && now.Before(l.expires) && l.expires.After(until) {
			until = l.expires
		}
	}
	return until, !until.IsZero()
}

// ended reports whether the session's work has ended.
func ended(sess *Session) bool {
	select {
	case <-sess.Work.Done():
		return true
	default:
		return false
	}
}
