package vaultproc

import (
	"context"
	"errors"
	"io"
	"log"
	"sync"

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
)

// Message kinds every vault process knows. A request carries an id that front chooses; its answer
// carries the same id. Messages the vault process sends unasked carry id 0.
const (
	KindHello   = "hello"   // asks for the vault process's version, which the answer carries
	KindExit    = "exit"    // front: end now. Refused while work runs
	KindEnding  = "ending"  // the vault process, unasked: my work has ended, may I exit?
	KindStay    = "stay"    // front: not yet, requests are on their way
	KindRetired = "retired" // answer: this process takes nothing new; ask the next one
	KindError   = "error"   // answer: refused; the body says why
)

// Handler answers one request. It runs on the server's only receiving goroutine, so it answers at
// once and starts long work (a sync, a command) on its own goroutine, holding a Work. A request's
// file, if any, belongs to the handler.
type Handler func(m link.Message) link.Message

// Server is the vault process's end of the link: it answers front's requests under the process's
// life rules, and tells front when the process may exit.
type Server struct {
	link     *link.Link
	life     *Life
	log      *log.Logger
	version  string
	handlers map[string]Handler
}

// NewServer returns a server for the vault process. version is the build's, for hello.
func NewServer(l *link.Link, life *Life, version string, logger *log.Logger) *Server {
	return &Server{link: l, life: life, log: logger, version: version, handlers: map[string]Handler{}}
}

// Handle sets the handler of a kind of request.
func (s *Server) Handle(kind string, h Handler) { s.handlers[kind] = h }

// Serve answers requests until front lets the process exit, front closes the link, or ctx ends. It
// returns nil when the process should exit normally.
func (s *Server) Serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		// Unblock the receiving goroutine: the process is done with the link.
		_ = s.link.Close()
		wg.Wait()
	}()
	wg.Go(func() { s.life.Watch(ctx) })
	wg.Go(func() {
		select {
		case <-s.life.Done():
			s.askToEnd()
		case <-ctx.Done():
		}
	})
	type received struct {
		m   link.Message
		err error
	}
	in := make(chan received)
	wg.Go(func() {
		for {
			m, err := s.link.Receive()
			select {
			case in <- received{m, err}:
			case <-ctx.Done():
				if m.File != nil {
					_ = m.File.Close()
				}
				return
			}
			if err != nil {
				return
			}
		}
	})
	for {
		var r received
		select {
		case r = <-in:
		case <-ctx.Done():
			return ctx.Err()
		}
		if errors.Is(r.err, io.EOF) {
			return nil
		}
		if r.err != nil {
			return r.err
		}
		if exit := s.handle(r.m); exit {
			return nil
		}
	}
}

// handle answers one message and reports whether the process ends now.
func (s *Server) handle(m link.Message) bool {
	switch m.Kind {
	case KindExit:
		closeFile(m)
		if s.life.Retired() || s.life.idle() {
			return true
		}
		s.send(link.Message{Kind: KindError, ID: m.ID, Body: []byte("work is running")})
		return false
	case KindStay:
		closeFile(m)
		return false
	case KindHello:
		closeFile(m)
		s.send(link.Message{Kind: KindHello, ID: m.ID, Body: []byte(s.version)})
	default:
		h := s.handlers[m.Kind]
		switch {
		case s.life.Retired():
			closeFile(m)
			s.send(link.Message{Kind: KindRetired, ID: m.ID})
		case h == nil:
			closeFile(m)
			s.send(link.Message{Kind: KindError, ID: m.ID, Body: []byte("unknown message")})
		default:
			answer := h(m)
			answer.ID = m.ID
			s.send(answer)
		}
	}
	s.life.Check()
	if s.life.Retired() {
		// Ask again after each answer: front said stay while requests were on their way.
		s.askToEnd()
	}
	return false
}

func (s *Server) askToEnd() { s.send(link.Message{Kind: KindEnding}) }

func (s *Server) send(m link.Message) {
	if err := s.link.Send(m); err != nil && s.log != nil {
		s.log.Printf("link: %v", err)
	}
}

func closeFile(m link.Message) {
	if m.File != nil {
		_ = m.File.Close()
	}
}

// Refuse returns the answer that refuses a request with a reason, for a handler.
func Refuse(err error) link.Message {
	if errors.Is(err, ErrRetired) {
		return link.Message{Kind: KindRetired}
	}
	return link.Message{Kind: KindError, Body: []byte(err.Error())}
}

// idle reports whether no work runs: a process front may end at once.
func (l *Life) idle() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.works) == 0
}
