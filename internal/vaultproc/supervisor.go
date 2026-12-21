package vaultproc

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
)

var (
	// ErrNotRunning answers a call that may not start a vault process when none runs.
	ErrNotRunning = errors.New("vaultproc: no vault process runs")
	// ErrProcessEnded answers a call whose process ended before it answered.
	ErrProcessEnded = errors.New("vaultproc: the vault process ended before it answered")
	// ErrKeptEnding answers a call that met only retiring processes.
	ErrKeptEnding = errors.New("vaultproc: the vault process kept ending")
)

// callTries bounds how many retiring processes one call meets before it gives up.
const callTries = 10

// exitGrace is how long front waits, after letting a process exit, before it kills it.
const exitGrace = 5 * time.Second

// Process is a started vault process, as front sees it.
type Process struct {
	Link *link.Link
	Wait func() error // waits for the process to end and closes the link
	Kill func() error
	Pid  func() int // nil when unknown
}

// Starter starts a vault process.
type Starter func() (Process, error)

// ProgramStarter starts the program at path as `<path> vault`, without a shell.
func ProgramStarter(path string, env []string) Starter {
	return func() (Process, error) {
		c, err := link.Start(path, []string{"vault"}, env)
		if err != nil {
			return Process{}, err
		}
		return Process{Link: c.Link, Wait: c.Wait, Kill: c.Kill, Pid: c.Pid}, nil
	}
}

// Supervisor is front's half of the vault process's life: it starts one process at a time, passes
// requests to it, and lets it exit only when no request is on its way.
type Supervisor struct {
	start Starter
	log   *log.Logger

	// OnMessage receives what the vault process sends unasked, other than its request to end. It runs
	// on the reading goroutine. A message's file belongs to it.
	OnMessage func(link.Message)
	// OnExit runs after a vault process ended, with what Wait returned.
	OnExit func(error)
	// OnRequest answers a request the vault process sends front (Server.Ask). It runs on the reading
	// goroutine, so it answers at once. Without it, requests are refused.
	OnRequest func(link.Message) link.Message

	mu     sync.Mutex
	cur    *proc
	nextID uint64
	starts int
}

type proc struct {
	p       Process
	done    chan struct{}
	read    chan struct{} // closed when every message the process sent has been read
	closing bool
	out     int // requests sent and not answered
	calls   map[uint64]chan link.Message
}

// NewSupervisor returns a supervisor that starts processes with start.
func NewSupervisor(start Starter, logger *log.Logger) *Supervisor {
	return &Supervisor{start: start, log: logger}
}

// Running reports whether a vault process runs and takes requests.
func (s *Supervisor) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur != nil && !s.cur.closing
}

// Starts counts the processes started so far.
func (s *Supervisor) Starts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.starts
}

// Call sends a request and waits for its answer. When start is true and no process runs, it starts
// one; otherwise it answers ErrNotRunning. A process that has retired is waited for, and the next one
// asked. m.File stays the caller's: it is open after Call returns, and the caller closes it.
func (s *Supervisor) Call(ctx context.Context, m link.Message, start bool) (link.Message, error) {
	for range callTries {
		p, err := s.get(ctx, start)
		if err != nil {
			return link.Message{}, err
		}
		s.mu.Lock()
		if p.closing || s.cur != p {
			s.mu.Unlock()
			continue
		}
		s.nextID++
		m.ID = s.nextID
		answer := make(chan link.Message, 1)
		p.calls[m.ID] = answer
		p.out++
		err = p.p.Link.Send(m)
		if err != nil {
			delete(p.calls, m.ID)
			p.out--
		}
		s.mu.Unlock()
		if err != nil {
			select {
			case <-p.done:
			case <-ctx.Done():
				return link.Message{}, context.Cause(ctx)
			}
			continue
		}
		a, err := p.await(ctx, answer)
		if err != nil {
			return link.Message{}, err
		}
		if a.Kind != KindRetired {
			return a, nil
		}
		select {
		case <-p.done:
		case <-ctx.Done():
			return link.Message{}, context.Cause(ctx)
		}
	}
	return link.Message{}, ErrKeptEnding
}

// await waits for the answer to a request sent to p. A process may answer and end before the caller
// runs again, and select picks at random among ready cases, so an ended process's answer is looked for
// before the call fails. Every answer it sent is delivered before done closes (see wait).
func (p *proc) await(ctx context.Context, answer <-chan link.Message) (link.Message, error) {
	select {
	case a := <-answer:
		return a, nil
	case <-p.done:
		select {
		case a := <-answer:
			return a, nil
		default:
			return link.Message{}, ErrProcessEnded
		}
	case <-ctx.Done():
		return link.Message{}, context.Cause(ctx)
	}
}

// Stop kills the running process, if any, and waits for it to end.
func (s *Supervisor) Stop() {
	s.mu.Lock()
	p := s.cur
	s.mu.Unlock()
	if p == nil {
		return
	}
	_ = p.p.Kill()
	<-p.done
}

// get returns the running process, starting one when allowed. Only one runs at a time: a process
// that has been let go is waited for first.
func (s *Supervisor) get(ctx context.Context, start bool) (*proc, error) {
	for {
		s.mu.Lock()
		p := s.cur
		if p != nil && !p.closing {
			s.mu.Unlock()
			return p, nil
		}
		if p != nil {
			s.mu.Unlock()
			select {
			case <-p.done:
			case <-ctx.Done():
				return nil, context.Cause(ctx)
			}
			continue
		}
		if !start {
			s.mu.Unlock()
			return nil, ErrNotRunning
		}
		started, err := s.start()
		if err != nil {
			s.mu.Unlock()
			return nil, err
		}
		p = &proc{p: started, done: make(chan struct{}), read: make(chan struct{}), calls: map[uint64]chan link.Message{}}
		s.cur = p
		s.starts++
		s.mu.Unlock()
		if s.log != nil && started.Pid != nil {
			s.log.Printf("started a vault process, pid %d", started.Pid())
		}
		go s.read(p)
		go s.wait(p)
		return p, nil
	}
}

func (s *Supervisor) read(p *proc) {
	defer close(p.read)
	for {
		m, err := p.p.Link.Receive()
		if err != nil {
			s.mu.Lock()
			closing := p.closing
			s.mu.Unlock()
			if !closing {
				// The link broke under a running process: nothing can reach it any more.
				_ = p.p.Kill()
			}
			return
		}
		switch {
		case m.ID&AskBit != 0:
			answer := link.Message{Kind: KindError, Body: []byte("front takes no requests")}
			if s.OnRequest != nil {
				answer = s.OnRequest(m)
			}
			closeFile(m)
			answer.ID = m.ID
			if err := p.p.Link.Send(answer); err != nil && s.log != nil {
				s.log.Printf("link: %v", err)
			}
		case m.ID != 0:
			closeFile(m)
			s.mu.Lock()
			answer := p.calls[m.ID]
			if answer != nil {
				delete(p.calls, m.ID)
				p.out--
			}
			s.mu.Unlock()
			if answer != nil {
				answer <- m
			}
		case m.Kind == KindEnding:
			s.mu.Lock()
			reply := KindStay
			if p.out == 0 {
				reply, p.closing = KindExit, true
			}
			err := p.p.Link.Send(link.Message{Kind: reply})
			s.mu.Unlock()
			if err == nil && reply == KindExit {
				go s.killLate(p)
			}
		case s.OnMessage != nil:
			s.OnMessage(m)
		default:
			closeFile(m)
		}
	}
}

// killLate kills a process that was let go and has not exited.
func (s *Supervisor) killLate(p *proc) {
	select {
	case <-p.done:
	case <-time.After(exitGrace):
		if s.log != nil {
			s.log.Printf("the vault process did not exit; killing it")
		}
		_ = p.p.Kill()
	}
}

func (s *Supervisor) wait(p *proc) {
	err := p.p.Wait()
	// Wait closed the link; what the process sent before it ended is read first, so a job's last
	// state is recorded before OnExit runs.
	<-p.read
	s.mu.Lock()
	if s.cur == p {
		s.cur = nil
	}
	p.closing = true
	s.mu.Unlock()
	close(p.done)
	if s.OnExit != nil {
		s.OnExit(err)
	}
}
