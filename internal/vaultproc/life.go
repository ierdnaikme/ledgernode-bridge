// Package vaultproc is the vault process's life (spec/operations.md, section 3): what keeps it alive,
// when it ends, and how front starts it and asks it things.
//
// A vault process is either waiting (holding a challenge key, or serving only the sign-in page) or
// open for work: a sync, a terminal command or an admin session. Work that arrives while a process
// runs joins it. A challenge is never work. Once the process has had work and the last of it has
// ended, it retires: it drops its challenges, takes nothing new and exits. It never goes back to
// waiting, so a token that polls for challenges can't keep a process that held secrets alive.
package vaultproc

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Limits are the times of spec/operations.md, section 3.
type Limits struct {
	Challenge  time.Duration // a challenge key is kept this long after it was made
	PageWait   time.Duration // a waiting process serves the sign-in page this long after its last request
	Sync       time.Duration // a sync's hard limit
	Command    time.Duration // a terminal command's hard limit
	AdminIdle  time.Duration // an admin session's idle time, by default
	AdminTotal time.Duration // an admin session's hard limit
}

// DefaultLimits returns the spec's times.
func DefaultLimits() Limits {
	return Limits{
		Challenge:  90 * time.Second,
		PageWait:   60 * time.Second,
		Sync:       13*time.Minute + 30*time.Second,
		Command:    10 * time.Minute,
		AdminIdle:  15 * time.Minute,
		AdminTotal: 60 * time.Minute,
	}
}

// Kind is what a piece of work is.
type Kind int

// The three kinds of work that keep a vault process open.
const (
	KindSync Kind = iota + 1
	KindCommand
	KindAdmin
)

func (k Kind) String() string {
	switch k {
	case KindSync:
		return "sync"
	case KindCommand:
		return "command"
	case KindAdmin:
		return "admin session"
	}
	return "unknown"
}

var (
	// ErrRetired refuses anything new once the process's work has ended. Front waits for the process
	// to exit and asks the next one.
	ErrRetired = errors.New("vaultproc: this vault process has ended its work")
	// ErrDeadline ends work at its hard limit.
	ErrDeadline = errors.New("vaultproc: the work reached its time limit")
	// ErrIdle ends an admin session after its idle time.
	ErrIdle = errors.New("vaultproc: the session was idle too long")
	// ErrRotating stops a sync because a rotation is about to make a new root (spec/storage.md, section 3).
	ErrRotating = errors.New("vaultproc: a rotation stopped the sync")
	// ErrEnded is the cause of work its owner ended.
	ErrEnded = errors.New("vaultproc: the work ended")
)

// BusyError refuses work because work of the same kind runs. It names what runs, so the person who
// asked learns why (two terminal commands at once must not lose the reason).
type BusyError struct {
	Kind    Kind
	Running string // the name of the work that runs
}

func (e *BusyError) Error() string {
	if e.Running == "" {
		return fmt.Sprintf("another %s is running", e.Kind)
	}
	return fmt.Sprintf("another %s is running: %s", e.Kind, e.Running)
}

// Life holds a vault process's state. Its methods may be called from any goroutine.
type Life struct {
	lim Limits
	now func() time.Time

	mu         sync.Mutex
	challenges map[string]*Held
	pageUntil  time.Time
	works      map[*Work]struct{}
	hadWork    bool
	retired    bool
	done       chan struct{} // closed when the process should exit
	wake       chan struct{} // a change that may move the next deadline
	argon      argonQueue
	holding    string // the work that keeps new syncs out, such as a pairing, or ""
}

// Held is a challenge the process holds for a phone: the bytes every read returns, what the process
// needs to answer the sync it approves (the challenge key), and its end. A Value with a Wipe method
// is wiped when the challenge is dropped.
type Held struct {
	Body    []byte
	Value   any
	Expires time.Time
}

// NewLife returns the life of a new process. now nil uses time.Now.
func NewLife(lim Limits, now func() time.Time) *Life {
	if now == nil {
		now = time.Now
	}
	return &Life{
		lim:        lim,
		now:        now,
		challenges: map[string]*Held{},
		works:      map[*Work]struct{}{},
		done:       make(chan struct{}),
		wake:       make(chan struct{}, 1),
	}
}

// Done is closed when the process should exit: it has retired, or it waited and nothing came.
func (l *Life) Done() <-chan struct{} { return l.done }

// Retired reports whether the process takes nothing new.
func (l *Life) Retired() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.retired
}

// Challenge returns the phone's current challenge, the same bytes for as long as it lives, or makes a
// new one with make, which is given the latest end it may have. Holding a challenge is not work.
func (l *Life) Challenge(phone string, make func(now, latest time.Time) (Held, error)) (Held, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.checkLocked(now)
	if l.retired {
		return Held{}, ErrRetired
	}
	if c := l.challenges[phone]; c != nil {
		return *c, nil
	}
	latest := now.Add(l.lim.Challenge)
	h, err := make(now, latest)
	if err != nil {
		return Held{}, err
	}
	if h.Expires.IsZero() || h.Expires.After(latest) {
		h.Expires = latest
	}
	if !now.Before(h.Expires) {
		wipe(h)
		return Held{}, errors.New("vaultproc: a challenge that ended as it was made")
	}
	l.challenges[phone] = &h
	l.poke()
	return h, nil
}

// HeldChallenge returns the phone's current challenge, if the process holds one.
func (l *Life) HeldChallenge(phone string) (Held, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.checkLocked(l.now())
	c := l.challenges[phone]
	if c == nil {
		return Held{}, false
	}
	return *c, true
}

// EndChallenge drops the phone's challenge: used up, ended by failures, or of an epoch that ended.
func (l *Life) EndChallenge(phone string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dropLocked(phone)
	l.checkLocked(l.now())
}

// DropChallenges drops every challenge the process holds.
func (l *Life) DropChallenges() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dropAllLocked()
	l.checkLocked(l.now())
}

func (l *Life) dropLocked(phone string) {
	if c := l.challenges[phone]; c != nil {
		wipe(*c)
		delete(l.challenges, phone)
	}
}

func (l *Life) dropAllLocked() {
	for phone := range l.challenges {
		l.dropLocked(phone)
	}
}

func wipe(h Held) {
	if w, ok := h.Value.(interface{ Wipe() }); ok {
		w.Wipe()
	}
}

// PageRequest records a request for the sign-in page. While no work has come, it keeps the process
// waiting for PageWait more; after that, a page request is the session's business (Work.Touch).
func (l *Life) PageRequest() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.checkLocked(now)
	if l.retired {
		return ErrRetired
	}
	if !l.hadWork {
		l.pageUntil = now.Add(l.lim.PageWait)
		l.poke()
	}
	return nil
}

// Begin starts work, which keeps the process open until it ends. A second sync or a second terminal
// command while one runs is refused with a *BusyError; an admin session joins whatever runs, and work
// of another kind joins it. name says what the work is, for the refusal's reason.
func (l *Life) Begin(kind Kind, name string) (*Work, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.checkLocked(now)
	if l.retired {
		return nil, ErrRetired
	}
	if kind == KindSync && l.holding != "" {
		return nil, &BusyError{Kind: kind, Running: l.holding}
	}
	if kind == KindSync || kind == KindCommand {
		for w := range l.works {
			if w.kind == kind {
				return nil, &BusyError{Kind: kind, Running: w.name}
			}
		}
	}
	w := &Work{life: l, kind: kind, name: name, started: now, activity: now, done: make(chan struct{})}
	switch kind {
	case KindSync:
		w.deadline = now.Add(l.lim.Sync)
	case KindCommand:
		w.deadline = now.Add(l.lim.Command)
	case KindAdmin:
		w.deadline = now.Add(l.lim.AdminTotal)
		w.idle = l.lim.AdminIdle
	default:
		return nil, fmt.Errorf("vaultproc: unknown kind %d", kind)
	}
	ctx, cancel := context.WithCancelCause(context.WithValue(context.Background(), workKey{}, w))
	w.ctx, w.cancel = ctx, cancel
	l.works[w] = struct{}{}
	l.hadWork = true
	l.pageUntil = time.Time{}
	l.poke()
	return w, nil
}

// HoldSyncs keeps new syncs out while a change that must not meet one runs, such as the steps of a
// pairing: Begin refuses a sync with a *BusyError naming it. It fails the same way when a sync runs
// already, or another holder holds. The caller calls release when the change is done.
func (l *Life) HoldSyncs(name string) (release func(), err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.holding != "" {
		return nil, &BusyError{Kind: KindCommand, Running: l.holding}
	}
	for w := range l.works {
		if w.kind == KindSync {
			return nil, &BusyError{Kind: KindSync, Running: w.name}
		}
	}
	l.holding = name
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			l.holding = ""
			l.mu.Unlock()
		})
	}, nil
}

// SyncsHeld reports whether HoldSyncs keeps new syncs out.
func (l *Life) SyncsHeld() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.holding != ""
}

// Running reports how many pieces of work of the kind run.
func (l *Life) Running(kind Kind) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.checkLocked(l.now())
	n := 0
	for w := range l.works {
		if w.kind == kind {
			n++
		}
	}
	return n
}

// BeforeRotate is the vault's rotation hook (spec/storage.md, section 3, step 1): it drops every
// challenge, stops every running sync but the one ctx belongs to (an open that finds a rotation owed
// runs it inside its own sync), and waits until they have ended or ctx ends.
func (l *Life) BeforeRotate(ctx context.Context) {
	own := WorkFrom(ctx)
	l.mu.Lock()
	l.dropAllLocked()
	var stopped []*Work
	for w := range l.works {
		if w.kind == KindSync && w != own {
			w.cancel(ErrRotating)
			stopped = append(stopped, w)
		}
	}
	l.mu.Unlock()
	for _, w := range stopped {
		select {
		case <-w.done:
		case <-ctx.Done():
			return
		}
	}
}

// Check applies every time limit now and ends a waiting process that has nothing left to wait for.
// The server calls it after answering each request; Watch calls it when a limit falls due.
func (l *Life) Check() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.decideLocked(l.now(), true)
}

// Watch applies the time limits as they fall due, until the process should exit or ctx ends.
func (l *Life) Watch(ctx context.Context) {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	due := false // the first pass, and a pass after a change, end no wait: only a limit falling due does
	for {
		l.mu.Lock()
		now := l.now()
		l.decideLocked(now, due)
		next, ok := l.nextLocked()
		l.mu.Unlock()
		select {
		case <-l.done:
			return
		default:
		}
		wait := time.Hour
		if ok {
			wait = max(next.Sub(now), time.Millisecond)
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
			return
		case <-l.done:
			return
		case <-l.wake:
			due = false
		case <-timer.C:
			due = true
		}
	}
}

// poke wakes Watch after a change. The caller holds l.mu.
func (l *Life) poke() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// checkLocked ends what is due and decides whether the process ends. The caller holds l.mu.
//
// A process that has had no work ends only when waitOver is true: a request is being answered
// right now, so an entry method (which may be the process's first request) must not end the wait that
// the request itself is about to start.
func (l *Life) checkLocked(now time.Time) { l.decideLocked(now, false) }

func (l *Life) decideLocked(now time.Time, waitOver bool) {
	if l.retired {
		return
	}
	for phone, c := range l.challenges {
		if !now.Before(c.Expires) {
			l.dropLocked(phone)
		}
	}
	for w := range l.works {
		if cause := w.dueLocked(now); cause != nil {
			l.finishLocked(w, cause)
		}
	}
	if len(l.works) > 0 {
		return
	}
	if l.hadWork || (waitOver && len(l.challenges) == 0 && !now.Before(l.pageUntil)) {
		l.retireLocked()
	}
}

// nextLocked is the next time a limit falls due. The caller holds l.mu.
func (l *Life) nextLocked() (time.Time, bool) {
	var next time.Time
	add := func(t time.Time) {
		if !t.IsZero() && (next.IsZero() || t.Before(next)) {
			next = t
		}
	}
	for _, c := range l.challenges {
		add(c.Expires)
	}
	add(l.pageUntil)
	for w := range l.works {
		add(w.deadline)
		if w.idle > 0 {
			add(w.idleEndLocked())
		}
	}
	return next, !next.IsZero()
}

func (l *Life) retireLocked() {
	l.retired = true
	l.dropAllLocked()
	l.pageUntil = time.Time{}
	close(l.done)
}

func (l *Life) finishLocked(w *Work, cause error) {
	if _, ok := l.works[w]; !ok {
		return
	}
	delete(l.works, w)
	w.cancel(cause)
	close(w.done)
	l.poke()
}

// Work is one reason the process stays open.
type Work struct {
	life     *Life
	kind     Kind
	name     string
	started  time.Time
	deadline time.Time // moves only when the owner's settings set an admin session's length

	// Admin sessions only.
	idle        time.Duration
	activity    time.Time
	pausedUntil time.Time

	ctx    context.Context
	cancel context.CancelCauseFunc
	done   chan struct{}
}

type workKey struct{}

// WorkFrom returns the work a context belongs to, or nil.
func WorkFrom(ctx context.Context) *Work {
	w, _ := ctx.Value(workKey{}).(*Work)
	return w
}

// Kind is what the work is.
func (w *Work) Kind() Kind { return w.kind }

// Rename sets the name a refusal gives for this work, once it is known: a terminal command's name
// arrives after the work began.
func (w *Work) Rename(name string) {
	w.life.mu.Lock()
	defer w.life.mu.Unlock()
	w.name = name
}

// Deadline is the work's hard limit. Only SetLimits moves it, as a session begins.
func (w *Work) Deadline() time.Time {
	w.life.mu.Lock()
	defer w.life.mu.Unlock()
	return w.deadline
}

// Limits returns an admin session's idle time and its whole length; idle is zero for other work.
func (w *Work) Limits() (idle, total time.Duration) {
	l := w.life
	l.mu.Lock()
	defer l.mu.Unlock()
	return w.idle, w.deadline.Sub(w.started)
}

// Context ends when the work ends, at its limits, or when a rotation stops a sync; context.Cause
// says which. Everything the work does derives from it.
func (w *Work) Context() context.Context { return w.ctx }

// Done is closed when the work has ended.
func (w *Work) Done() <-chan struct{} { return w.done }

// End ends the work. When it was the last, the process retires.
func (w *Work) End() {
	l := w.life
	l.mu.Lock()
	defer l.mu.Unlock()
	l.finishLocked(w, ErrEnded)
	l.checkLocked(l.now())
}

// Touch records activity in an admin session: it moves the idle clock, never the hard limit. It
// reports false once the work has ended.
func (w *Work) Touch() bool {
	l := w.life
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.checkLocked(now)
	if _, ok := l.works[w]; !ok {
		return false
	}
	w.activity = now
	l.poke()
	return true
}

// SetIdle changes an admin session's idle time (the owner may adjust it). The new time counts from the
// last activity.
func (w *Work) SetIdle(d time.Duration) {
	l := w.life
	l.mu.Lock()
	defer l.mu.Unlock()
	if w.idle > 0 && d > 0 {
		w.idle = d
		l.poke()
		l.checkLocked(l.now())
	}
}

// SetLimits sets an admin session's idle time and whole length, as the owner chose them; the whole
// length counts from the session's start. It reports false once the work has ended.
func (w *Work) SetLimits(idle, total time.Duration) bool {
	l := w.life
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.works[w]; !ok || w.kind != KindAdmin || idle <= 0 || total <= 0 {
		return false
	}
	w.idle = idle
	w.deadline = w.started.Add(total)
	if w.pausedUntil.After(w.deadline) {
		w.pausedUntil = w.deadline
	}
	l.poke()
	l.checkLocked(l.now())
	return true
}

// PauseIdle stops an admin session's idle clock until the given time, clipped to the hard limit:
// while a bank link is valid the owner may be at the bank's site. It reports false once the work has
// ended.
func (w *Work) PauseIdle(until time.Time) bool {
	l := w.life
	l.mu.Lock()
	defer l.mu.Unlock()
	l.checkLocked(l.now())
	if _, ok := l.works[w]; !ok {
		return false
	}
	if until.After(w.deadline) {
		until = w.deadline
	}
	if until.After(w.pausedUntil) {
		w.pausedUntil = until
	}
	l.poke()
	return true
}

// ResumeIdle starts the idle clock again, counting from now.
func (w *Work) ResumeIdle() {
	l := w.life
	l.mu.Lock()
	defer l.mu.Unlock()
	w.pausedUntil = time.Time{}
	w.activity = l.now()
	l.poke()
}

// dueLocked returns why the work must end now, or nil. The caller holds the life's lock.
func (w *Work) dueLocked(now time.Time) error {
	if !now.Before(w.deadline) {
		return ErrDeadline
	}
	if w.idle > 0 && !now.Before(w.idleEndLocked()) {
		return ErrIdle
	}
	return nil
}

// idleEndLocked is when an admin session ends for idleness: the idle time after its last activity,
// or after the end of a pause, whichever is later. The caller holds the life's lock.
func (w *Work) idleEndLocked() time.Time {
	return maxTime(w.activity, w.pausedUntil).Add(w.idle)
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
