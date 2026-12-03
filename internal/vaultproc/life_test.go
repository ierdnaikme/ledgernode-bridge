package vaultproc

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)} }

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newTestLife() (*Life, *clock) {
	c := newClock()
	return NewLife(DefaultLimits(), c.now), c
}

func ended(l *Life) bool {
	l.Check()
	select {
	case <-l.Done():
		return true
	default:
		return false
	}
}

// counter makes challenges that differ, and counts them.
type counter struct{ n int }

func (c *counter) make(_, _ time.Time) (Held, error) {
	c.n++
	return Held{Body: fmt.Appendf(nil, "challenge-%d", c.n)}, nil
}

func mustBegin(t *testing.T, l *Life, k Kind, name string) *Work {
	t.Helper()
	w, err := l.Begin(k, name)
	if err != nil {
		t.Fatalf("begin %s: %v", name, err)
	}
	return w
}

func TestChallengeSameBytesForItsLife(t *testing.T) {
	t.Parallel()
	l, c := newTestLife()
	var mk counter
	first, err := l.Challenge("phone", mk.make)
	if err != nil {
		t.Fatal(err)
	}
	c.add(89 * time.Second)
	again, err := l.Challenge("phone", mk.make)
	if err != nil || string(again.Body) != string(first.Body) || mk.n != 1 {
		t.Fatalf("a read within 90 s: %q, %v, %d made", again, err, mk.n)
	}
	if ended(l) {
		t.Fatal("a waiting process ended while it held a live challenge")
	}
	// Holding a challenge is waiting, not work: when it expires, the process ends.
	c.add(time.Second)
	if !ended(l) {
		t.Fatal("a waiting process outlived its challenge")
	}
	if _, err := l.Challenge("phone", mk.make); !errors.Is(err, ErrRetired) {
		t.Fatalf("a read after the end: %v", err)
	}
}

// A token that polls for challenges must not keep a finished process, and the secrets its work held,
// alive (spec/unlock.md, section 6).
func TestPollingDoesNotKeepFinishedProcessAlive(t *testing.T) {
	t.Parallel()
	l, c := newTestLife()
	var mk counter
	w := mustBegin(t, l, KindCommand, "pair")

	// Control: while work runs, polling goes on past a challenge's life and the process stays.
	var last []byte
	for range 20 {
		b, err := l.Challenge("phone", mk.make)
		if err != nil {
			t.Fatalf("poll during work: %v", err)
		}
		last = b.Body
		c.add(10 * time.Second)
		if ended(l) {
			t.Fatal("the process ended while work ran")
		}
	}
	if mk.n < 2 {
		t.Fatalf("200 s of polling made %d challenges; expected a new one after 90 s", mk.n)
	}

	// The work ends with a challenge held: the process ends at once and drops it.
	if _, ok := l.HeldChallenge("phone"); !ok {
		t.Fatal("no challenge held before the work ended")
	}
	w.End()
	if !ended(l) {
		t.Fatal("the process did not end when its work ended")
	}
	if b, ok := l.HeldChallenge("phone"); ok {
		t.Fatalf("the retired process still holds challenge %q", b)
	}
	for range 3 {
		if b, err := l.Challenge("phone", mk.make); !errors.Is(err, ErrRetired) {
			t.Fatalf("a poll after the work: %q, %v (last during work %q)", b, err, last)
		}
		c.add(time.Second)
	}
	// Nor does anything else bring it back to waiting.
	if err := l.PageRequest(); !errors.Is(err, ErrRetired) {
		t.Fatalf("page request: %v", err)
	}
	if _, err := l.Begin(KindSync, "sync"); !errors.Is(err, ErrRetired) {
		t.Fatalf("sync: %v", err)
	}
}

func TestSyncDuringAdminSessionJoinsIt(t *testing.T) {
	t.Parallel()
	l, _ := newTestLife()
	admin := mustBegin(t, l, KindAdmin, "session")
	sync := mustBegin(t, l, KindSync, "sync")
	if l.Running(KindSync) != 1 || l.Running(KindAdmin) != 1 {
		t.Fatalf("running: %d syncs, %d sessions", l.Running(KindSync), l.Running(KindAdmin))
	}
	admin.End()
	if ended(l) {
		t.Fatal("the process ended with the session while the sync that joined it ran")
	}
	sync.End()
	if !ended(l) {
		t.Fatal("the process outlived its last work")
	}
}

func TestSecondCommandRefusedWithReason(t *testing.T) {
	t.Parallel()
	l, _ := newTestLife()
	// Control: the first command of a process is taken.
	first := mustBegin(t, l, KindCommand, "pair")
	_, err := l.Begin(KindCommand, "rotate")
	var busy *BusyError
	if !errors.As(err, &busy) || busy.Running != "pair" || !strings.Contains(err.Error(), "another command is running: pair") {
		t.Fatalf("second command: %v", err)
	}
	// A sync and a session still join the running command.
	s := mustBegin(t, l, KindSync, "sync")
	if _, err := l.Begin(KindSync, "sync"); !errors.As(err, &busy) || busy.Kind != KindSync {
		t.Fatalf("second sync: %v", err)
	}
	a := mustBegin(t, l, KindAdmin, "session")
	first.End()
	s.End()
	a.End()
	if !ended(l) {
		t.Fatal("not ended")
	}
}

func TestHardLimits(t *testing.T) {
	t.Parallel()
	lim := DefaultLimits()
	for _, tc := range []struct {
		kind  Kind
		limit time.Duration
	}{{KindSync, 13*time.Minute + 30*time.Second}, {KindCommand, 10 * time.Minute}} {
		l, c := newTestLife()
		w := mustBegin(t, l, tc.kind, tc.kind.String())
		if !w.Deadline().Equal(c.now().Add(tc.limit)) {
			t.Fatalf("%s deadline %v", tc.kind, w.Deadline().Sub(c.now()))
		}
		c.add(tc.limit - time.Second)
		if ended(l) || w.Context().Err() != nil {
			t.Fatalf("%s ended before its limit", tc.kind)
		}
		c.add(time.Second)
		if !ended(l) {
			t.Fatalf("%s outlived its limit", tc.kind)
		}
		if !errors.Is(context.Cause(w.Context()), ErrDeadline) {
			t.Fatalf("%s cause %v", tc.kind, context.Cause(w.Context()))
		}
		select {
		case <-w.Done():
		default:
			t.Fatalf("%s not done", tc.kind)
		}
	}
	if lim.Challenge != 90*time.Second || lim.PageWait != time.Minute {
		t.Fatalf("limits %+v", lim)
	}
}

func TestAdminSessionIdleAndTotal(t *testing.T) {
	t.Parallel()
	l, c := newTestLife()
	w := mustBegin(t, l, KindAdmin, "session")
	// Activity moves the idle clock, never the 60-minute limit.
	for range 4 {
		c.add(14 * time.Minute)
		if !w.Touch() {
			t.Fatal("touch refused before the limits")
		}
	}
	// 56 minutes in, with activity a moment ago: the hard limit still ends it at 60.
	c.add(4*time.Minute - time.Second)
	if ended(l) {
		t.Fatal("ended before 60 minutes")
	}
	c.add(time.Second)
	if !ended(l) || !errors.Is(context.Cause(w.Context()), ErrDeadline) || w.Touch() {
		t.Fatalf("after 60 minutes of activity: cause %v", context.Cause(w.Context()))
	}

	l, c = newTestLife()
	w = mustBegin(t, l, KindAdmin, "session")
	c.add(15*time.Minute - time.Second)
	if ended(l) {
		t.Fatal("ended before 15 idle minutes")
	}
	c.add(time.Second)
	if !ended(l) || !errors.Is(context.Cause(w.Context()), ErrIdle) {
		t.Fatalf("after 15 idle minutes: cause %v", context.Cause(w.Context()))
	}
}

func TestAdminIdleClockPausedWhileBankLinkValid(t *testing.T) {
	t.Parallel()
	l, c := newTestLife()
	w := mustBegin(t, l, KindAdmin, "session")
	c.add(10 * time.Minute)
	// A GoCardless link is valid for 20 minutes: the idle clock stops meanwhile.
	if !w.PauseIdle(c.now().Add(20 * time.Minute)) {
		t.Fatal("pause refused")
	}
	c.add(20 * time.Minute)
	if ended(l) {
		t.Fatal("the session ended for idleness while the clock was stopped")
	}
	// The idle time counts again from the end of the pause.
	c.add(15*time.Minute - time.Second)
	if ended(l) {
		t.Fatal("ended before 15 idle minutes after the pause")
	}
	c.add(time.Second)
	if !ended(l) || !errors.Is(context.Cause(w.Context()), ErrIdle) {
		t.Fatalf("cause %v", context.Cause(w.Context()))
	}

	// A pause never passes the hard limit.
	l, c = newTestLife()
	w = mustBegin(t, l, KindAdmin, "session")
	w.PauseIdle(c.now().Add(3 * time.Hour))
	c.add(time.Hour)
	if !ended(l) || !errors.Is(context.Cause(w.Context()), ErrDeadline) {
		t.Fatalf("a pause past the limit: cause %v", context.Cause(w.Context()))
	}

	// Resuming counts from now.
	l, c = newTestLife()
	w = mustBegin(t, l, KindAdmin, "session")
	w.PauseIdle(c.now().Add(20 * time.Minute))
	c.add(5 * time.Minute)
	w.ResumeIdle()
	c.add(15*time.Minute - time.Second)
	if ended(l) {
		t.Fatal("ended early after resume")
	}
	c.add(time.Second)
	if !ended(l) {
		t.Fatal("not ended 15 minutes after resume")
	}
}

func TestWaitingForSignInPage(t *testing.T) {
	t.Parallel()
	l, c := newTestLife()
	if err := l.PageRequest(); err != nil {
		t.Fatal(err)
	}
	c.add(59 * time.Second)
	if err := l.PageRequest(); err != nil {
		t.Fatal(err)
	}
	c.add(59 * time.Second)
	if ended(l) {
		t.Fatal("ended within 60 s of the last page request")
	}
	c.add(time.Second)
	if !ended(l) {
		t.Fatal("still waiting 60 s after the last page request")
	}
}

// A process started for something that leaves nothing to wait for ends at once.
func TestNothingToWaitFor(t *testing.T) {
	t.Parallel()
	l, _ := newTestLife()
	if !ended(l) {
		t.Fatal("a process with nothing to do did not end")
	}
}

func TestBeforeRotateStopsOtherSyncsAndDropsChallenges(t *testing.T) {
	t.Parallel()
	l, _ := newTestLife()
	var mk counter
	admin := mustBegin(t, l, KindAdmin, "session")
	sync := mustBegin(t, l, KindSync, "sync")
	if _, err := l.Challenge("phone", mk.make); err != nil {
		t.Fatal(err)
	}
	// The sync's owner ends it once its context ends, as a fetch does.
	go func() {
		<-sync.Context().Done()
		sync.End()
	}()
	l.BeforeRotate(admin.Context())
	select {
	case <-sync.Done():
	default:
		t.Fatal("BeforeRotate returned before the sync ended")
	}
	if !errors.Is(context.Cause(sync.Context()), ErrRotating) {
		t.Fatalf("cause %v", context.Cause(sync.Context()))
	}
	if _, ok := l.HeldChallenge("phone"); ok {
		t.Fatal("a challenge survived the rotation")
	}
	if admin.Context().Err() != nil {
		t.Fatal("the session was stopped")
	}

	// A rotation that runs inside a sync's own open doesn't stop that sync.
	own := mustBegin(t, l, KindSync, "sync")
	l.BeforeRotate(own.Context())
	if own.Context().Err() != nil {
		t.Fatal("the rotation stopped the sync it runs in")
	}
	own.End()
	admin.End()
}

func TestArgon2OneAtATimeTerminalFirst(t *testing.T) {
	t.Parallel()
	l, _ := newTestLife()
	ctx := t.Context()
	release, err := l.Argon2(ctx, FromPage)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var order []string
	var wg sync.WaitGroup
	wait := func(name string, terminal bool) {
		defer wg.Done()
		r, err := l.Argon2(ctx, terminal)
		if err != nil {
			t.Error(err)
			return
		}
		mu.Lock()
		order = append(order, name)
		mu.Unlock()
		r()
	}
	queued := func(page, terminal int) {
		for {
			l.argon.mu.Lock()
			p, tm := len(l.argon.page), len(l.argon.terminal)
			l.argon.mu.Unlock()
			if p == page && tm == terminal {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}
	wg.Add(3)
	go wait("page-1", FromPage)
	queued(1, 0)
	go wait("page-2", FromPage)
	queued(2, 0)
	go wait("terminal", FromTerminal)
	queued(2, 1)
	release()
	wg.Wait()
	if strings.Join(order, ",") != "terminal,page-1,page-2" {
		t.Fatalf("order %v", order)
	}

	// A waiter that gives up leaves the queue.
	release, _ = l.Argon2(ctx, FromPage)
	gone, cancel := context.WithCancel(ctx)
	errc := make(chan error, 1)
	go func() {
		_, err := l.Argon2(gone, FromTerminal)
		errc <- err
	}()
	queued(0, 1)
	cancel()
	if err := <-errc; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled waiter: %v", err)
	}
	release()
	r, err := l.Argon2(ctx, FromPage)
	if err != nil {
		t.Fatal(err)
	}
	r()
}
