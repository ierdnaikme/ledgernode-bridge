package vaultproc

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
)

// fakeVault runs vault processes inside the test, each over a real socketpair.
type fakeVault struct {
	t      *testing.T
	limits Limits
	setup  func(*Server, *Life)
	mu     sync.Mutex
	lives  []*Life
}

func (f *fakeVault) start() (Process, error) {
	a, b, err := link.Pair()
	if err != nil {
		return Process{}, err
	}
	front, err := link.New(a)
	if err != nil {
		_ = b.Close()
		return Process{}, err
	}
	vaultEnd, err := link.New(b)
	if err != nil {
		_ = front.Close()
		return Process{}, err
	}
	life := NewLife(f.limits, nil)
	s := NewServer(vaultEnd, life, "test", nil)
	f.setup(s, life)
	f.mu.Lock()
	f.lives = append(f.lives, life)
	f.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		err := s.Serve(context.Background())
		_ = vaultEnd.Close()
		done <- err
	}()
	var once sync.Once
	var result error
	return Process{
		Link: front,
		Wait: func() error {
			once.Do(func() { result = <-done; _ = front.Close() })
			return result
		},
		Kill: func() error { return vaultEnd.Close() },
	}, nil
}

func testLimits() Limits {
	lim := DefaultLimits()
	lim.Challenge = 300 * time.Millisecond
	lim.PageWait = 300 * time.Millisecond
	return lim
}

// handlers sets the requests the tests use: a challenge, a command that runs until told to end, and
// a sync.
func handlers(release <-chan struct{}) func(*Server, *Life) {
	return func(s *Server, life *Life) {
		s.Handle("challenge", func(link.Message) link.Message {
			h, err := life.Challenge("phone", func(_, _ time.Time) (Held, error) { return Held{Body: []byte(rand.Text())}, nil })
			if err != nil {
				return Refuse(err)
			}
			return link.Message{Kind: "challenge", Body: h.Body}
		})
		begin := func(kind Kind) Handler {
			return func(m link.Message) link.Message {
				w, err := life.Begin(kind, string(m.Body))
				if err != nil {
					return Refuse(err)
				}
				go func() {
					select {
					case <-release:
					case <-w.Context().Done():
					}
					w.End()
				}()
				return link.Message{Kind: "begun"}
			}
		}
		s.Handle("command", begin(KindCommand))
		s.Handle("sync", begin(KindSync))
		s.Handle("admin", begin(KindAdmin))
	}
}

func newSupervisor(t *testing.T, setup func(*Server, *Life)) (*Supervisor, *fakeVault) {
	t.Helper()
	fv := &fakeVault{t: t, limits: testLimits(), setup: setup}
	sv := NewSupervisor(fv.start, nil)
	t.Cleanup(sv.Stop)
	return sv, fv
}

func call(t *testing.T, sv *Supervisor, kind, body string) link.Message {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	m, err := sv.Call(ctx, link.Message{Kind: kind, Body: []byte(body)}, true)
	if err != nil {
		t.Fatalf("%s: %v", kind, err)
	}
	return m
}

func waitStopped(t *testing.T, sv *Supervisor) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for sv.Running() {
		if time.Now().After(deadline) {
			t.Fatal("the vault process did not end")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Over the link: polling for challenges after the work ended reaches a new process, never the one
// that held the work.
func TestPollingTokenGetsNewProcessAfterWork(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	sv, _ := newSupervisor(t, handlers(release))
	first := call(t, sv, "challenge", "")
	if got := call(t, sv, "command", "pair"); got.Kind != "begun" {
		t.Fatalf("command: %+v", got)
	}
	// Control: while the command runs, polls are answered by the same process, past a challenge's life.
	for range 8 {
		call(t, sv, "challenge", "")
		time.Sleep(60 * time.Millisecond)
	}
	if sv.Starts() != 1 || !sv.Running() {
		t.Fatalf("during work: %d starts, running %v", sv.Starts(), sv.Running())
	}
	close(release)
	waitStopped(t, sv)
	after := call(t, sv, "challenge", "")
	if sv.Starts() != 2 || string(after.Body) == string(first.Body) {
		t.Fatalf("after work: %d starts", sv.Starts())
	}
}

func TestWaitingProcessEndsWhenChallengeExpires(t *testing.T) {
	t.Parallel()
	sv, _ := newSupervisor(t, handlers(nil))
	a := call(t, sv, "challenge", "")
	b := call(t, sv, "challenge", "")
	if string(a.Body) != string(b.Body) || sv.Starts() != 1 {
		t.Fatal("two reads within the challenge's life differ")
	}
	waitStopped(t, sv)
	c := call(t, sv, "challenge", "")
	if string(c.Body) == string(a.Body) || sv.Starts() != 2 {
		t.Fatal("a read after the process ended got the old challenge")
	}
}

func TestSyncJoinsRunningSession(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	sv, _ := newSupervisor(t, handlers(release))
	call(t, sv, "admin", "session")
	if got := call(t, sv, "sync", "sync"); got.Kind != "begun" {
		t.Fatalf("sync: %+v", got)
	}
	if sv.Starts() != 1 {
		t.Fatalf("the sync started process %d", sv.Starts())
	}
	close(release)
	waitStopped(t, sv)
}

// Two commands at once: the second is refused and its reason reaches the caller every time.
func TestSecondCommandReasonReachesCaller(t *testing.T) {
	t.Parallel()
	for i := range 30 {
		release := make(chan struct{})
		sv, _ := newSupervisor(t, handlers(release))
		var wg sync.WaitGroup
		answers := make([]link.Message, 2)
		for j, name := range []string{"pair", "rotate"} {
			wg.Go(func() { answers[j] = call(t, sv, "command", name) })
		}
		wg.Wait()
		var begun, refused int
		for _, a := range answers {
			switch {
			case a.Kind == "begun":
				begun++
			case a.Kind == KindError && strings.HasPrefix(string(a.Body), "another command is running: "):
				refused++
			default:
				t.Fatalf("run %d: answer %q %q", i, a.Kind, a.Body)
			}
		}
		if begun != 1 || refused != 1 {
			t.Fatalf("run %d: %d begun, %d refused", i, begun, refused)
		}
		close(release)
		waitStopped(t, sv)
		sv.Stop()
	}
}

// Requests that race a process's end are answered by the next process, never lost.
func TestRequestsRacingTheEnd(t *testing.T) {
	t.Parallel()
	var n atomic.Int64
	sv, _ := newSupervisor(t, func(s *Server, life *Life) {
		// Each request is a short piece of work: the process retires as soon as it is done.
		s.Handle("work", func(link.Message) link.Message {
			w, err := life.Begin(KindAdmin, "work")
			if err != nil {
				return Refuse(err)
			}
			n.Add(1)
			go func() {
				time.Sleep(time.Millisecond)
				w.End()
			}()
			return link.Message{Kind: "done"}
		})
	})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 25 {
				if m := call(t, sv, "work", ""); m.Kind != "done" {
					t.Errorf("answer %q", m.Kind)
				}
			}
		})
	}
	wg.Wait()
	if n.Load() != 200 {
		t.Fatalf("%d of 200 requests done", n.Load())
	}
	t.Logf("%d processes for 200 requests", sv.Starts())
}

func TestAnswerOutlivesItsProcess(t *testing.T) {
	t.Parallel()
	p := &proc{done: make(chan struct{})}
	close(p.done)
	// Both are ready each time; a plain select would drop about half of the answers.
	for range 100 {
		answer := make(chan link.Message, 1)
		answer <- link.Message{Kind: "answer"}
		if a, err := p.await(t.Context(), answer); err != nil || a.Kind != "answer" {
			t.Fatalf("an answer sent before the end: %q, %v", a.Kind, err)
		}
	}
	// Control: without an answer, the end is reported.
	if _, err := p.await(t.Context(), make(chan link.Message, 1)); !errors.Is(err, ErrProcessEnded) {
		t.Fatalf("no answer: %v", err)
	}
}

func TestNotRunningAndEnded(t *testing.T) {
	t.Parallel()
	sv, _ := newSupervisor(t, handlers(nil))
	if _, err := sv.Call(t.Context(), link.Message{Kind: "challenge"}, false); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("no process, no start: %v", err)
	}
	if sv.Starts() != 0 {
		t.Fatal("started a process")
	}
	// Control: the same call may start one.
	call(t, sv, "challenge", "")

	// A process killed before it answers ends the call.
	block := make(chan struct{})
	sv2, _ := newSupervisor(t, func(s *Server, _ *Life) {
		s.Handle("slow", func(link.Message) link.Message { <-block; return link.Message{Kind: "late"} })
	})
	errc := make(chan error, 1)
	go func() {
		_, err := sv2.Call(t.Context(), link.Message{Kind: "slow"}, true)
		errc <- err
	}()
	for !sv2.Running() {
		time.Sleep(time.Millisecond)
	}
	// A real process dies at once; this one's handler is let go after its link is cut.
	go sv2.Stop()
	time.Sleep(50 * time.Millisecond)
	close(block)
	if err := <-errc; !errors.Is(err, ErrProcessEnded) {
		t.Fatalf("killed: %v", err)
	}
}

// An exit while work runs is refused; hello is answered by a retired process too.
func TestExitRefusedWhileWorkRuns(t *testing.T) {
	t.Parallel()
	a, b, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	front, _ := link.New(a)
	vaultEnd, _ := link.New(b)
	defer func() { _ = front.Close() }()
	life := NewLife(testLimits(), nil)
	w := mustBegin(t, life, KindCommand, "pair")
	s := NewServer(vaultEnd, life, "v-test", nil)
	served := make(chan error, 1)
	go func() { served <- s.Serve(t.Context()) }()
	if err := front.Send(link.Message{Kind: KindExit, ID: 1}); err != nil {
		t.Fatal(err)
	}
	if m, err := front.Receive(); err != nil || m.Kind != KindError || m.ID != 1 {
		t.Fatalf("exit during work: %+v, %v", m, err)
	}
	w.End()
	// The process asks to end; front lets it.
	if m, err := front.Receive(); err != nil || m.Kind != KindEnding {
		t.Fatalf("after work: %+v, %v", m, err)
	}
	if err := front.Send(link.Message{Kind: KindHello, ID: 2}); err != nil {
		t.Fatal(err)
	}
	if m, err := front.Receive(); err != nil || m.Kind != KindHello || string(m.Body) != "v-test" {
		t.Fatalf("hello: %+v, %v", m, err)
	}
	if m, err := front.Receive(); err != nil || m.Kind != KindEnding {
		t.Fatalf("ending again: %+v, %v", m, err)
	}
	if err := front.Send(link.Message{Kind: KindExit}); err != nil {
		t.Fatal(err)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}

// The vault process asks front, and front answers with OnRequest.
func TestAskFront(t *testing.T) {
	t.Parallel()
	var server *Server
	ready := make(chan struct{})
	sv, _ := newSupervisor(t, func(s *Server, life *Life) {
		server = s
		s.Handle("hold", func(link.Message) link.Message {
			if _, err := life.Begin(KindAdmin, "hold"); err != nil {
				return Refuse(err)
			}
			close(ready)
			return link.Message{Kind: "hold"}
		})
	})
	sv.OnRequest = func(m link.Message) link.Message {
		return link.Message{Kind: "answer", Body: append([]byte("front got "), m.Body...)}
	}
	call(t, sv, "hold", "")
	<-ready
	a, err := server.Ask(t.Context(), link.Message{Kind: "question", Body: []byte("x")})
	if err != nil || a.Kind != "answer" || string(a.Body) != "front got x" {
		t.Fatalf("ask: %+v, %v", a, err)
	}
	// Front's own requests keep working beside the vault process's.
	if m := call(t, sv, KindHello, ""); m.Kind != KindHello || string(m.Body) != "test" {
		t.Fatalf("front's call: %+v", m)
	}
	sv.Stop()
	if _, err := server.Ask(t.Context(), link.Message{Kind: "question"}); err == nil {
		t.Fatal("asked over a closed link")
	}
}
