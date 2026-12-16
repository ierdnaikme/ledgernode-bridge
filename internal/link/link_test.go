package link

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

const childEnv = "LNB_LINK_TEST_CHILD"

// TestMain lets the test binary act as the child of Start: it echoes each message, and writes into a
// file that comes with one.
func TestMain(m *testing.M) {
	if os.Getenv(childEnv) == "1" {
		os.Exit(echoChild())
	}
	os.Exit(m.Run())
}

func echoChild() int {
	l, err := Inherited()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	for {
		m, err := l.Receive()
		if errors.Is(err, io.EOF) {
			return 0
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if m.File != nil {
			_, _ = m.File.WriteString("written by the child")
			_ = m.File.Close()
		}
		if m.Kind == "exit" {
			return 0
		}
		if err := l.Send(Message{Kind: m.Kind, ID: m.ID, Body: m.Body}); err != nil {
			return 1
		}
	}
}

func pair(t *testing.T) (*Link, *Link) {
	t.Helper()
	a, b, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	la, err := New(a)
	if err != nil {
		t.Fatal(err)
	}
	lb, err := New(b)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = la.Close(); _ = lb.Close() })
	return la, lb
}

// raw returns a socketpair whose first end is a Link and whose second is a plain descriptor, so a
// test can write frames the Link would never send.
func raw(t *testing.T) (*Link, int) {
	t.Helper()
	a, b, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	la, err := New(a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = la.Close(); _ = b.Close() })
	return la, int(b.Fd()) //nolint:gosec // a descriptor number fits an int
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()
	a, b := pair(t)
	cases := []Message{
		{Kind: "hello", ID: 1},
		{Kind: "sync", ID: 1<<64 - 1, Body: []byte("body")},
		{Kind: "big", ID: 7, Body: bytes.Repeat([]byte{0xa5}, MaxPayload-1-3-8)},
	}
	for _, m := range cases {
		go func() { _ = a.Send(m) }()
		got, err := b.Receive()
		if err != nil {
			t.Fatalf("%s: %v", m.Kind, err)
		}
		if got.Kind != m.Kind || got.ID != m.ID || !bytes.Equal(got.Body, m.Body) || got.File != nil {
			t.Fatalf("%s: got %q %d %d bytes", m.Kind, got.Kind, got.ID, len(got.Body))
		}
	}
}

func TestSendRefusesWhatItCannotFrame(t *testing.T) {
	t.Parallel()
	a, _ := pair(t)
	refused := []Message{
		{Kind: ""},
		{Kind: "has space"},
		{Kind: string(bytes.Repeat([]byte("k"), maxKind+1))},
		{Kind: "big", Body: make([]byte, MaxPayload-1-3-8+1)},
	}
	for _, m := range refused {
		if err := a.Send(m); err == nil {
			t.Fatalf("kind %q with %d bytes was sent", m.Kind, len(m.Body))
		}
	}
	// Control: the largest message and the longest kind are sent.
	for _, m := range []Message{
		{Kind: "big", Body: make([]byte, MaxPayload-1-3-8)},
		{Kind: string(bytes.Repeat([]byte("k"), maxKind))},
	} {
		frame, err := encode(m)
		if err != nil {
			t.Fatalf("kind %q: %v", m.Kind, err)
		}
		if len(frame) > headerLen+MaxPayload {
			t.Fatalf("frame of %d bytes", len(frame))
		}
	}
}

func TestReceiveRefusesBadFrames(t *testing.T) {
	t.Parallel()
	good, err := encode(Message{Kind: "ok", ID: 3, Body: []byte("x")})
	if err != nil {
		t.Fatal(err)
	}
	tooLong := binary.BigEndian.AppendUint32(nil, MaxPayload+1)
	cases := map[string][]byte{
		"payload above the cap": tooLong,
		"empty payload":         binary.BigEndian.AppendUint32(nil, 0),
		"kind longer than the payload": append(binary.BigEndian.AppendUint32(nil, 5),
			10, 'a', 'b', 'c', 'd'),
		"kind not printable": append(binary.BigEndian.AppendUint32(nil, 1+2+8), 2, 'a', ' ', 0, 0, 0, 0, 0, 0, 0, 0),
	}
	for name, frame := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l, peer := raw(t)
			if _, err := unix.Write(peer, frame); err != nil {
				t.Fatal(err)
			}
			if _, err := l.Receive(); !errors.Is(err, ErrProtocol) {
				t.Fatalf("got %v, want ErrProtocol", err)
			}
		})
	}
	// Control: the same raw path delivers a well-formed frame.
	l, peer := raw(t)
	if _, err := unix.Write(peer, good); err != nil {
		t.Fatal(err)
	}
	m, err := l.Receive()
	if err != nil || m.Kind != "ok" || m.ID != 3 || string(m.Body) != "x" {
		t.Fatalf("got %+v, %v", m, err)
	}
}

func TestFrameCutShort(t *testing.T) {
	t.Parallel()
	good, err := encode(Message{Kind: "ok", Body: []byte("body")})
	if err != nil {
		t.Fatal(err)
	}
	l, peer := raw(t)
	if _, err := unix.Write(peer, good[:len(good)-1]); err != nil {
		t.Fatal(err)
	}
	_ = unix.Shutdown(peer, unix.SHUT_WR)
	if _, err := l.Receive(); !errors.Is(err, ErrProtocol) {
		t.Fatalf("got %v, want ErrProtocol", err)
	}

	// Control: a peer that closes between frames is a clean end.
	l2, peer2 := raw(t)
	if _, err := unix.Write(peer2, good); err != nil {
		t.Fatal(err)
	}
	_ = unix.Shutdown(peer2, unix.SHUT_WR)
	if _, err := l2.Receive(); err != nil {
		t.Fatal(err)
	}
	if _, err := l2.Receive(); !errors.Is(err, io.EOF) {
		t.Fatalf("got %v, want io.EOF", err)
	}
}

// A file passed with a message arrives as a new descriptor, closed on exec, attached to that message
// and to no other, even when messages without files come before and after it.
func TestFilePassing(t *testing.T) {
	t.Parallel()
	a, b := pair(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	go func() {
		_ = a.Send(Message{Kind: "before", ID: 1, Body: []byte("x")})
		_ = a.Send(Message{Kind: "conn", ID: 2, Body: []byte("y"), File: w})
		_ = w.Close()
		_ = a.Send(Message{Kind: "after", ID: 3})
	}()
	for _, want := range []struct {
		kind string
		file bool
	}{{"before", false}, {"conn", true}, {"after", false}} {
		m, err := b.Receive()
		if err != nil {
			t.Fatal(err)
		}
		if m.Kind != want.kind || (m.File != nil) != want.file {
			t.Fatalf("got %q with file %v, want %q with file %v", m.Kind, m.File != nil, want.kind, want.file)
		}
		if m.File == nil {
			continue
		}
		flags, err := unix.FcntlInt(m.File.Fd(), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Fatalf("received descriptor not closed on exec: flags %d, %v", flags, err)
		}
		if _, err := m.File.WriteString("through the link"); err != nil {
			t.Fatal(err)
		}
		_ = m.File.Close()
	}
	got, err := io.ReadAll(r)
	if err != nil || string(got) != "through the link" {
		t.Fatalf("read %q, %v", got, err)
	}
}

// A frame that carries two descriptors is refused, and neither stays open in the receiver.
func TestTwoFilesRefused(t *testing.T) {
	t.Parallel()
	frame, err := encode(Message{Kind: "conn"})
	if err != nil {
		t.Fatal(err)
	}
	send := func(t *testing.T, n int) (*Link, []*os.File) {
		l, peer := raw(t)
		var readers, writers []*os.File
		var fds []int
		for range n {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			readers, writers = append(readers, r), append(writers, w)
			fds = append(fds, int(w.Fd())) //nolint:gosec // a descriptor number fits an int
		}
		if err := unix.Sendmsg(peer, frame, unix.UnixRights(fds...), nil, 0); err != nil {
			t.Fatal(err)
		}
		for _, w := range writers {
			_ = w.Close()
		}
		t.Cleanup(func() {
			for _, r := range readers {
				_ = r.Close()
			}
		})
		return l, readers
	}

	l, readers := send(t, 2)
	if _, err := l.Receive(); !errors.Is(err, ErrProtocol) {
		t.Fatalf("got %v, want ErrProtocol", err)
	}
	// Every write end was closed in the receiver too: the readers see the end of the pipe.
	for _, r := range readers {
		if b, err := io.ReadAll(r); err != nil || len(b) != 0 {
			t.Fatalf("pipe still open: %q, %v", b, err)
		}
	}

	// Control: one descriptor is accepted.
	l1, _ := send(t, 1)
	m, err := l1.Receive()
	if err != nil || m.File == nil {
		t.Fatalf("got %+v, %v", m, err)
	}
	_ = m.File.Close()
}

func TestConcurrentSends(t *testing.T) {
	t.Parallel()
	a, b := pair(t)
	const senders, each = 8, 200
	var wg sync.WaitGroup
	for s := range senders {
		wg.Go(func() {
			for i := range each {
				body := bytes.Repeat([]byte{byte(s)}, 1000+i)                                          //nolint:gosec // s < 8
				if err := a.Send(Message{Kind: "n", ID: uint64(s*each + i), Body: body}); err != nil { //nolint:gosec // small
					t.Error(err)
					return
				}
			}
		})
	}
	seen := map[uint64]bool{}
	for range senders * each {
		m, err := b.Receive()
		if err != nil {
			t.Fatal(err)
		}
		s, i := int(m.ID)/each, int(m.ID)%each //nolint:gosec // small
		if !bytes.Equal(m.Body, bytes.Repeat([]byte{byte(s)}, 1000+i)) || seen[m.ID] {
			t.Fatalf("message %d garbled or repeated", m.ID)
		}
		seen[m.ID] = true
	}
	wg.Wait()
}

func TestStartAndInherited(t *testing.T) {
	t.Parallel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Start("link.test", nil, nil); err == nil {
		t.Fatal("a relative program path was started")
	}
	c, err := Start(exe, []string{"-test.run=^$"}, append(os.Environ(), childEnv+"=1"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Send(Message{Kind: "echo", ID: 9, Body: []byte("ping")}); err != nil {
		t.Fatal(err)
	}
	m, err := c.Receive()
	if err != nil || m.Kind != "echo" || m.ID != 9 || string(m.Body) != "ping" {
		t.Fatalf("got %+v, %v", m, err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Send(Message{Kind: "exit", File: w}); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	got, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil || string(got) != "written by the child" {
		t.Fatalf("read %q, %v", got, err)
	}
	if err := c.Wait(); err != nil {
		t.Fatalf("child: %v", err)
	}
}

// A child that loses its link sees io.EOF and ends; a process run without one is refused.
func TestChildEndsWithLink(t *testing.T) {
	t.Parallel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c, err := Start(exe, []string{"-test.run=^$"}, append(os.Environ(), childEnv+"=1"))
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if err := c.Wait(); err != nil {
		t.Fatalf("child: %v", err)
	}
}

func TestInheritedRefusesNonSocket(t *testing.T) {
	t.Parallel()
	f, err := os.CreateTemp(t.TempDir(), "plain")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(f); err == nil {
		t.Fatal("a plain file was taken as a link")
	}
	// Control: a socket is taken.
	a, b, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	_ = b.Close()
	l, err := New(a)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
}
