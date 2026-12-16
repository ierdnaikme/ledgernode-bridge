package vaultproc

import (
	"context"
	"sync"
)

// Who asks to run Argon2id.
const (
	FromPage     = false
	FromTerminal = true
)

// argonQueue lets one Argon2id run at a time (its memory adds up otherwise), and hands the turn to a
// waiting terminal command before a waiting sign-in on the page (spec/operations.md, section 3).
type argonQueue struct {
	mu       sync.Mutex
	busy     bool
	terminal []chan struct{}
	page     []chan struct{}
}

// Argon2 waits for the turn to run Argon2id and returns the function that gives it back. terminal is
// FromTerminal for a terminal command and FromPage for the sign-in page.
func (l *Life) Argon2(ctx context.Context, terminal bool) (release func(), err error) {
	return l.argon.acquire(ctx, terminal)
}

func (q *argonQueue) acquire(ctx context.Context, terminal bool) (func(), error) {
	q.mu.Lock()
	if !q.busy {
		q.busy = true
		q.mu.Unlock()
		return q.releaser(), nil
	}
	turn := make(chan struct{})
	if terminal {
		q.terminal = append(q.terminal, turn)
	} else {
		q.page = append(q.page, turn)
	}
	q.mu.Unlock()
	select {
	case <-turn:
		return q.releaser(), nil
	case <-ctx.Done():
		q.mu.Lock()
		defer q.mu.Unlock()
		if q.remove(turn) {
			return nil, context.Cause(ctx)
		}
		// The turn came at the same time: pass it on.
		q.passLocked()
		return nil, context.Cause(ctx)
	}
}

func (q *argonQueue) releaser() func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			q.mu.Lock()
			defer q.mu.Unlock()
			q.passLocked()
		})
	}
}

// passLocked gives the turn to the next waiter, terminal first, or frees it.
func (q *argonQueue) passLocked() {
	var next chan struct{}
	switch {
	case len(q.terminal) > 0:
		next, q.terminal = q.terminal[0], q.terminal[1:]
	case len(q.page) > 0:
		next, q.page = q.page[0], q.page[1:]
	default:
		q.busy = false
		return
	}
	close(next)
}

// remove takes a waiter out of the queue and reports whether it was still waiting.
func (q *argonQueue) remove(turn chan struct{}) bool {
	for _, list := range []*[]chan struct{}{&q.terminal, &q.page} {
		for i, c := range *list {
			if c == turn {
				*list = append((*list)[:i], (*list)[i+1:]...)
				return true
			}
		}
	}
	return false
}
