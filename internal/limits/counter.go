// Package limits holds front's limits (spec/api.md, section 6). Front keeps every count, including
// the failed admin sign-ins that the vault process reports, which a vault process would forget when it
// exits.
package limits

import (
	"container/list"
	"sync"
	"time"
)

// MaxKeys is how many keys a counter holds at once; a full counter drops its oldest entry.
const MaxKeys = 4096

// Counter counts events per key in fixed windows.
type Counter struct {
	limit  int
	window time.Duration
	max    int
	now    func() time.Time

	mu      sync.Mutex
	entries map[string]*list.Element
	order   *list.List // by window start: the front is the oldest
}

type entry struct {
	key   string
	start time.Time
	count int
}

// NewCounter returns a counter of limit events per window, for at most max keys. now nil uses
// time.Now.
func NewCounter(limit int, window time.Duration, max int, now func() time.Time) *Counter {
	if now == nil {
		now = time.Now
	}
	return &Counter{limit: limit, window: window, max: max, now: now, entries: map[string]*list.Element{}, order: list.New()}
}

// Allow counts one event and reports whether it is within the limit; when it isn't, how long until
// the window ends.
func (c *Counter) Allow(key string) (bool, time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, now := c.entryLocked(key)
	e.count++
	if e.count <= c.limit {
		return true, 0
	}
	return false, e.start.Add(c.window).Sub(now)
}

// Add counts one event without asking, such as a failure reported after it happened.
func (c *Counter) Add(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, _ := c.entryLocked(key)
	e.count++
}

// Blocked reports, without counting, whether the key has reached its limit, and for how long.
func (c *Counter) Blocked(key string) (bool, time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el := c.entries[key]
	if el == nil {
		return false, 0
	}
	e := el.Value.(*entry) //nolint:forcetypeassert // the list holds entries only
	now := c.now()
	// As in entryLocked, a clock that went back before the window's start ends the window.
	if !now.Before(e.start.Add(c.window)) || now.Before(e.start) || e.count < c.limit {
		return false, 0
	}
	return true, e.start.Add(c.window).Sub(now)
}

// Len is how many keys the counter holds.
func (c *Counter) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// entryLocked returns the key's entry in the current window, making it when needed. The caller
// holds c.mu.
func (c *Counter) entryLocked(key string) (*entry, time.Time) {
	now := c.now()
	if el := c.entries[key]; el != nil {
		e := el.Value.(*entry) //nolint:forcetypeassert // the list holds entries only
		if now.Before(e.start.Add(c.window)) && !now.Before(e.start) {
			return e, now
		}
		// A new window: the entry is now the newest.
		e.start, e.count = now, 0
		c.order.MoveToBack(el)
		return e, now
	}
	if len(c.entries) >= c.max {
		oldest := c.order.Front()
		c.order.Remove(oldest)
		delete(c.entries, oldest.Value.(*entry).key) //nolint:forcetypeassert // as above
	}
	e := &entry{key: key, start: now}
	c.entries[key] = c.order.PushBack(e)
	return e, now
}

// RetryAfter is a Retry-After value in whole seconds, at least 1.
func RetryAfter(d time.Duration) int {
	s := int((d + time.Second - 1) / time.Second)
	return max(s, 1)
}
