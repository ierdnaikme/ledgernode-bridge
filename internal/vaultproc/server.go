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

// AskBit marks the id of a request the vault process sends front, and of front's answer, so that
// they never meet the ids front chooses for its own requests.
const AskBit = uint64(1) << 63

// Handler answers one request. It runs on the server's only receiving goroutine, so it answers at
// once and starts long work (a sync, a command) on its own goroutine, holding a Work. A request's
// file, if any, belongs to the handler. A handler whose answer needs such work returns Later and
// answers with Reply when the work is done; front's request stays open until then.
type Handler func(m link.Message) link.Message

// kindLater is never sent: it marks a handler's answer that comes later, through Reply.
const kindLater = "\x00later"

// Later is a handler's answer when it answers later, with Reply.
var Later = link.Message{Kind: kindLater}

// Server is the vault process's end of the link: it answers front's requests under the process's
// life rules, and tells front when the process may exit.
type Server struct {
	link     *link.Link
	life     *Life
	log      *log.Logger
	version  string
	handlers map[string]Handler

	mu      sync.Mutex
	nextAsk uint64
	asks    map[uint64]chan link.Message
}

// ErrLinkClosed answers an Ask whose link closed first.
var ErrLinkClosed = errors.New("vaultproc: the link to front closed")

// NewServer returns a server for the vault process. version is the build's, for hello.
func NewServer(l *link.Link, life *Life, version string, logger *log.Logger) *Server {
	return &Server{link: l, life: life, log: logger, version: version, handlers: map[string]Handler{},
		asks: map[uint64]chan link.Message{}}
}

// Handle sets the handler of a kind of request.
func (s *Server) Handle(kind string, h Handler) { s.handlers[kind] = h }

// Ask sends front a request and waits for its answer. Front's limits live there: the vault process
// asks, for instance, whether a client may try to sign in.
func (s *Server) Ask(ctx context.Context, m link.Message) (link.Message, error) {
	s.mu.Lock()
	if s.asks == nil {
		s.mu.Unlock()
		return link.Message{}, ErrLinkClosed
	}
	s.nextAsk++
	m.ID = AskBit | s.nextAsk
	answer := make(chan link.Message, 1)
	s.asks[m.ID] = answer
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.asks, m.ID)
		s.mu.Unlock()
	}()
	if err := s.link.Send(m); err != nil {
		return link.Message{}, err
	}
	select {
	case a, ok := <-answer:
		if !ok {
			return link.Message{}, ErrLinkClosed
		}
		return a, nil
	case <-ctx.Done():
		return link.Message{}, context.Cause(ctx)
	}
}

// Reply answers front's request id, for a handler that returned Later.
func (s *Server) Reply(id uint64, m link.Message) {
	m.ID = id
	s.send(m)
}

// Notify tells front something it doesn't answer.
func (s *Server) Notify(kind string, body []byte) error {
	return s.link.Send(link.Message{Kind: kind, Body: body})
}

// endAsks fails every waiting Ask: the link is gone.
func (s *Server) endAsks() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.asks {
		close(c)
	}
	s.asks = nil
}

// answerAsk delivers front's answer to an Ask.
func (s *Server) answerAsk(m link.Message) {
	closeFile(m)
	s.mu.Lock()
	c := s.asks[m.ID]
	if c != nil {
		delete(s.asks, m.ID)
	}
	s.mu.Unlock()
	if c != nil {
		c <- m
	}
}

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
		s.endAsks()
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
		if r.m.ID&AskBit != 0 {
			s.answerAsk(r.m)
			continue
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
			if answer := h(m); answer.Kind != kindLater {
				answer.ID = m.ID
				s.send(answer)
			}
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
