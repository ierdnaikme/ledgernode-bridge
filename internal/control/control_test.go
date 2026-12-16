package control

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
)

func TestFrameRoundTrip(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	for _, p := range [][]byte{nil, []byte("hello"), bytes.Repeat([]byte{7}, MaxPayload)} {
		if err := WriteFrame(&b, TypeOutput, p); err != nil {
			t.Fatal(err)
		}
		typ, got, err := ReadFrame(&b)
		if err != nil || typ != TypeOutput || !bytes.Equal(got, p) {
			t.Fatalf("%d bytes: %c, %d bytes, %v", len(p), typ, len(got), err)
		}
	}
	if err := WriteFrame(&b, TypeOutput, make([]byte, MaxPayload+1)); err == nil {
		t.Fatal("wrote a payload above the limit")
	}
	if _, _, err := ReadFrame(&b); !errors.Is(err, io.EOF) {
		t.Fatalf("an empty stream: %v", err)
	}
	for name, raw := range map[string][]byte{
		"no type":   {0, 0, 0, 0},
		"too long":  {0, 1, 0, 2},
		"cut short": {0, 0, 0, 5, 'O', 'a'},
		"half head": {0, 0},
	} {
		if _, _, err := ReadFrame(bytes.NewReader(raw)); !errors.Is(err, ErrFrame) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestRequestEncoding(t *testing.T) {
	t.Parallel()
	args := []string{"pair", "-r", "plain"}
	b, err := EncodeRequest(args)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeRequest(b)
	if err != nil || strings.Join(got, " ") != "pair -r plain" {
		t.Fatalf("%q, %v", got, err)
	}
	for _, bad := range [][]string{nil, {""}, {"a\x00b"}, {"\xff"}, make([]string, maxArgs+1)} {
		if _, err := EncodeRequest(bad); err == nil {
			t.Fatalf("encoded %q", bad)
		}
	}
	for _, bad := range []string{"", "pair", "pair\x00\x00", "\x00", "\xff\x00"} {
		if _, err := DecodeRequest([]byte(bad)); !errors.Is(err, ErrFrame) {
			t.Fatalf("decoded %q: %v", bad, err)
		}
	}
}

// socketDir returns a short directory: a Unix socket's path is limited to about 100 bytes.
func socketDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "lnb-control-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return filepath.Join(d, "c")
}

func TestListenModes(t *testing.T) {
	t.Parallel()
	dir := socketDir(t)
	ln, err := Listen(dir)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{dir: 0o700, SocketPath(dir): 0o600} {
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm() != want {
			t.Fatalf("%s: %v, %v", path, fi.Mode(), err)
		}
	}
	_ = ln.Close()
	// Control: an existing directory of the right mode is reused, and a stale socket replaced.
	ln, err = Listen(dir)
	if err != nil {
		t.Fatalf("again: %v", err)
	}
	_ = ln.Close()

	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // a directory too open, on purpose
		t.Fatal(err)
	}
	if _, err := Listen(dir); err == nil || !strings.Contains(err.Error(), "not 700") {
		t.Fatalf("a directory others may enter: %v", err)
	}
	link := filepath.Join(filepath.Dir(dir), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // a directory's mode
		t.Fatal(err)
	}
	if _, err := Listen(link); err == nil {
		t.Fatal("listened through a link")
	}
}

// rig runs front's socket, a supervisor and vault processes inside the test.
type rig struct {
	dir   string
	sv    *vaultproc.Supervisor
	mu    sync.Mutex
	lives []*vaultproc.Life
}

func newRig(t *testing.T, lim vaultproc.Limits, commands map[string]Command) *rig {
	t.Helper()
	r := &rig{dir: socketDir(t)}
	r.sv = vaultproc.NewSupervisor(func() (vaultproc.Process, error) {
		a, b, err := link.Pair()
		if err != nil {
			return vaultproc.Process{}, err
		}
		front, _ := link.New(a)
		end, _ := link.New(b)
		life := vaultproc.NewLife(lim, nil)
		r.mu.Lock()
		r.lives = append(r.lives, life)
		r.mu.Unlock()
		s := vaultproc.NewServer(end, life, "test", nil)
		s.Handle(KindCommand, Handler(life, commands, nil))
		done := make(chan struct{})
		go func() { _ = s.Serve(context.Background()); _ = end.Close(); close(done) }()
		var once sync.Once
		return vaultproc.Process{
			Link: front,
			Wait: func() error { once.Do(func() { <-done; _ = front.Close() }); return nil },
			Kill: func() error { return end.Close() },
		}, nil
	}, nil)
	ln, err := Listen(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		defer close(served)
		Serve(ctx, ln, func(ctx context.Context, f *os.File) error {
			m, err := r.sv.Call(ctx, link.Message{Kind: KindCommand, File: f}, true)
			if err == nil && m.Kind != KindCommand {
				err = errors.New(string(m.Body))
			}
			return err
		}, nil)
	}()
	t.Cleanup(func() {
		cancel()
		<-served
		r.sv.Stop()
	})
	return r
}

// client runs a command with lines as its input and returns its status, output and error output.
func (r *rig) client(t *testing.T, args []string, input string) (int, string, string) {
	t.Helper()
	in, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	go func() { _, _ = io.WriteString(w, input); _ = w.Close() }()
	var out, errOut bytes.Buffer
	c := &Client{Dir: r.dir, Stdin: in, Stdout: &out, Stderr: &errOut}
	status := c.Run(args)
	return status, out.String(), errOut.String()
}

// dial opens a raw connection and sends a request.
func (r *rig) dial(t *testing.T, args ...string) net.Conn {
	t.Helper()
	conn, err := new(net.Dialer).DialContext(t.Context(), "unix", SocketPath(r.dir))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	req, _ := EncodeRequest(args)
	if err := WriteFrame(conn, TypeRequest, req); err != nil {
		t.Fatal(err)
	}
	return conn
}

func expectFrame(t *testing.T, conn net.Conn, typ byte, payload string) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	got, p, err := ReadFrame(conn)
	if err != nil || got != typ || string(p) != payload {
		t.Fatalf("expected %c %q, got %c %q, %v", typ, payload, got, p, err)
	}
}

func (r *rig) waitEnded(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for r.sv.Running() {
		if time.Now().After(deadline) {
			t.Fatal("the vault process did not end")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func testCommands(release <-chan struct{}) map[string]Command {
	return map[string]Command{
		"hello": func(s *Session) int {
			name, err := s.Ask("Name: ")
			if err != nil {
				return 1
			}
			_ = s.Print("hello %s\n", name)
			return 0
		},
		"wait": func(s *Session) int {
			_ = s.Print("waiting\n")
			select {
			case <-s.Context().Done():
			case <-release:
			}
			return 3
		},
	}
}

func TestCommandRuns(t *testing.T) {
	t.Parallel()
	r := newRig(t, vaultproc.DefaultLimits(), testCommands(nil))
	status, out, errOut := r.client(t, []string{"hello"}, "Ada\n")
	if status != 0 || out != "Name: hello Ada\n" || errOut != "" {
		t.Fatalf("status %d, %q, %q", status, out, errOut)
	}
	r.waitEnded(t)
	status, _, errOut = r.client(t, []string{"no-such"}, "")
	if status != StatusUsage || !strings.Contains(errOut, `unknown command "no-such"`) {
		t.Fatalf("unknown: %d, %q", status, errOut)
	}
}

// Two commands at once: the second is refused, and its terminal learns why, every time.
func TestSecondCommandRefusedWithReason(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	r := newRig(t, vaultproc.DefaultLimits(), testCommands(release))
	first := r.dial(t, "wait")
	expectFrame(t, first, TypeOutput, "waiting\n")
	for i := range 30 {
		status, _, errOut := r.client(t, []string{"hello"}, "Ada\n")
		if status != StatusFailed || errOut != "lnbridge: another command is running: wait\n" {
			t.Fatalf("try %d: status %d, %q", i, status, errOut)
		}
	}
	close(release)
	expectFrame(t, first, TypeExit, "\x03")
	r.waitEnded(t)
	// Control: once the first has ended, the same command runs.
	if status, out, _ := r.client(t, []string{"hello"}, "Ada\n"); status != 0 || !strings.Contains(out, "hello Ada") {
		t.Fatalf("after the first: %d, %q", status, out)
	}
}

// A client that goes away (Ctrl-C) ends its command, and the process ends with it.
func TestClientGoneEndsCommand(t *testing.T) {
	t.Parallel()
	r := newRig(t, vaultproc.DefaultLimits(), testCommands(nil))
	conn := r.dial(t, "wait")
	expectFrame(t, conn, TypeOutput, "waiting\n")
	// Control: while the client stays, the command and its process stay.
	time.Sleep(100 * time.Millisecond)
	if !r.sv.Running() {
		t.Fatal("the process ended while its command waited")
	}
	_ = conn.Close()
	r.waitEnded(t)
}

func TestCommandTimeLimit(t *testing.T) {
	t.Parallel()
	lim := vaultproc.DefaultLimits()
	lim.Command = 200 * time.Millisecond
	r := newRig(t, lim, testCommands(nil))
	status, out, errOut := r.client(t, []string{"wait"}, "")
	if status != StatusFailed || out != "waiting\n" || errOut != "lnbridge: wait stopped: it reached its time limit\n" {
		t.Fatalf("status %d, %q, %q", status, out, errOut)
	}
	r.waitEnded(t)
}

func TestNoRequestNoCommand(t *testing.T) {
	t.Parallel()
	r := newRig(t, vaultproc.DefaultLimits(), testCommands(nil))
	conn, err := new(net.Dialer).DialContext(t.Context(), "unix", SocketPath(r.dir))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := WriteFrame(conn, TypeInput, []byte("x")); err != nil {
		t.Fatal(err)
	}
	expectFrame(t, conn, TypeExit, "\x02lnbridge: no command\n")
	r.waitEnded(t)
}

// A secret is read only from a terminal; a pipe is refused before anything is read.
func TestSecretNeedsTerminal(t *testing.T) {
	t.Parallel()
	r := newRig(t, vaultproc.DefaultLimits(), map[string]Command{
		"secret": func(s *Session) int {
			if _, err := s.AskSecret("Passphrase: "); err != nil {
				return 1
			}
			return 0
		},
	})
	status, _, errOut := r.client(t, []string{"secret"}, "hunter2\n")
	if status != StatusFailed || !strings.Contains(errOut, "reads a secret from a terminal") {
		t.Fatalf("%d, %q", status, errOut)
	}
	r.waitEnded(t)
}

func TestNoSocket(t *testing.T) {
	t.Parallel()
	var errOut bytes.Buffer
	c := &Client{Dir: socketDir(t), Stdin: os.Stdin, Stdout: io.Discard, Stderr: &errOut}
	if status := c.Run([]string{"pair"}); status != StatusFailed || !strings.Contains(errOut.String(), "is the container running") {
		t.Fatalf("%d, %q", status, errOut.String())
	}
}
