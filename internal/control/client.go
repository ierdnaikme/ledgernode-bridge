package control

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"golang.org/x/term"
)

// maxLine bounds a typed line.
const maxLine = 4096

// Client runs one terminal command through the control socket.
type Client struct {
	Dir    string    // the socket's directory
	Stdin  *os.File  // the terminal, or what stands for it
	Stdout io.Writer // output and prompts
	Stderr io.Writer // the reason a command failed
}

// Run sends the command and serves its prompts until it ends, and returns its exit status. Ctrl-C
// closes the connection, which ends the command in the vault process.
func (c *Client) Run(args []string) int {
	req, err := EncodeRequest(args)
	if err != nil {
		c.fail("lnbridge: %v", err)
		return StatusUsage
	}
	conn, err := new(net.Dialer).DialContext(context.Background(), "unix", SocketPath(c.Dir))
	if err != nil {
		c.fail("lnbridge: can't reach Bridge's control socket (is the container running?): %v", err)
		return StatusFailed
	}
	defer func() { _ = conn.Close() }()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(signals)

	// Refused at once, the vault process may close before it reads the request: its answer can still be
	// read, so a failed write is not the end.
	_ = WriteFrame(conn, TypeRequest, req)

	type frame struct {
		t   byte
		p   []byte
		err error
	}
	frames := make(chan frame)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			t, p, err := ReadFrame(conn)
			select {
			case frames <- frame{t, p, err}:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	lines := bufio.NewReaderSize(c.Stdin, maxLine)
	for {
		var f frame
		select {
		case f = <-frames:
		case <-signals:
			_, _ = fmt.Fprintln(c.Stdout)
			return StatusInterrupted
		}
		if f.err != nil {
			if errors.Is(f.err, io.EOF) {
				c.fail("lnbridge: Bridge ended the command without a result")
			} else {
				c.fail("lnbridge: %v", f.err)
			}
			return StatusFailed
		}
		switch f.t {
		case TypeOutput:
			_, _ = c.Stdout.Write(f.p)
		case TypePrompt, TypeSecret:
			line, status, ok := c.answer(lines, f.t == TypeSecret, string(f.p), signals)
			if !ok {
				return status
			}
			err := WriteFrame(conn, TypeInput, line)
			clear(line)
			if err != nil {
				c.fail("lnbridge: %v", err)
				return StatusFailed
			}
		case TypeExit:
			if len(f.p) < 1 {
				c.fail("lnbridge: malformed answer")
				return StatusFailed
			}
			status := int(f.p[0])
			out := c.Stdout
			if status != StatusOK {
				out = c.Stderr
			}
			_, _ = out.Write(f.p[1:])
			return status
		default:
			c.fail("lnbridge: malformed answer")
			return StatusFailed
		}
	}
}

// answer prints a prompt and reads one line, without echo for a secret. Ctrl-C while it waits ends
// the command, with the terminal's echo restored.
func (c *Client) answer(lines *bufio.Reader, secret bool, prompt string, signals <-chan os.Signal) ([]byte, int, bool) {
	fd := int(c.Stdin.Fd()) //nolint:gosec // a descriptor number fits an int
	var restore func()
	if secret {
		if !term.IsTerminal(fd) {
			c.fail("lnbridge: this command reads a secret from a terminal; run it with docker exec -it")
			return nil, StatusFailed, false
		}
		state, err := term.GetState(fd)
		if err != nil {
			c.fail("lnbridge: %v", err)
			return nil, StatusFailed, false
		}
		restore = func() { _ = term.Restore(fd, state) }
		defer restore()
	}
	_, _ = io.WriteString(c.Stdout, prompt)
	type read struct {
		line []byte
		err  error
	}
	got := make(chan read, 1)
	go func() {
		if secret {
			b, err := term.ReadPassword(fd)
			got <- read{b, err}
			return
		}
		s, err := lines.ReadString('\n')
		if err == nil || (errors.Is(err, io.EOF) && s != "") {
			got <- read{[]byte(strings.TrimRight(s, "\r\n")), nil}
			return
		}
		got <- read{nil, err}
	}()
	select {
	case r := <-got:
		if secret {
			_, _ = fmt.Fprintln(c.Stdout)
		}
		if r.err != nil {
			c.fail("lnbridge: no answer: %v", r.err)
			return nil, StatusFailed, false
		}
		if len(r.line) > maxLine {
			clear(r.line)
			c.fail("lnbridge: that line is too long")
			return nil, StatusFailed, false
		}
		return r.line, 0, true
	case <-signals:
		_, _ = fmt.Fprintln(c.Stdout)
		return nil, StatusInterrupted, false
	}
}

func (c *Client) fail(format string, a ...any) {
	_, _ = fmt.Fprintf(c.Stderr, format+"\n", a...)
}
