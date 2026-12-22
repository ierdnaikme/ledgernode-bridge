package control

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	xterm "golang.org/x/term"

	"github.com/ierdnaikme/ledgernode-bridge/internal/ptytest"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
)

const secretPrompt = "Passphrase: "

// promptHook writes to the terminal and calls atPrompt once the prompt is written, before the client
// can take its next step. What a test does there comes as early as a person or a paste ever could.
type promptHook struct {
	tty      *os.File
	atPrompt func()
}

func (h promptHook) Write(p []byte) (int, error) {
	n, err := h.tty.Write(p)
	if string(p) == secretPrompt {
		h.atPrompt()
	}
	return n, err
}

func termios(t *testing.T, tty *os.File) unix.Termios {
	t.Helper()
	s, err := unix.IoctlGetTermios(int(tty.Fd()), ioctlGetTermios) //nolint:gosec // a descriptor number fits an int
	if err != nil {
		t.Fatal(err)
	}
	return *s
}

func echoes(t *testing.T, tty *os.File) bool {
	t.Helper()
	return termios(t, tty).Lflag&unix.ECHO != 0
}

// Echo is off before the prompt shows, so an answer typed or pasted the moment it appears is not
// shown, and none of it is lost.
func TestSecretPromptShowsWithEchoOff(t *testing.T) {
	t.Parallel()
	const secret = "correct horse battery staple"
	got := make(chan string, 1)
	r := newRig(t, vaultproc.DefaultLimits(), map[string]Command{
		"secret": func(s *Session) int {
			b, err := s.AskSecret(secretPrompt)
			if err != nil {
				return 1
			}
			got <- string(b)
			return 0
		},
	})
	term, slave := ptytest.Open(t)
	before := termios(t, slave)
	if before.Lflag&unix.ECHO == 0 {
		t.Fatal("a new terminal does not echo, so this test would prove nothing")
	}
	var errOut bytes.Buffer
	c := &Client{Dir: r.dir, Stdin: slave, Stderr: &errOut, Stdout: promptHook{slave, func() {
		if echoes(t, slave) {
			t.Error("the prompt shows while the terminal still echoes")
		}
		term.Type(secret + "\r")
	}}}
	if status := c.Run([]string{"secret"}); status != StatusOK {
		t.Fatalf("status %d, %q", status, errOut.String())
	}
	if s := <-got; s != secret {
		t.Errorf("the command got %q, want %q", s, secret)
	}
	// What the client wrote, and any echo, is on the screen once this is.
	const end = "end of output"
	_, _ = io.WriteString(slave, end)
	term.Expect(end)
	if out := strings.TrimSuffix(term.Output(), end); out != secretPrompt+"\r\n" {
		t.Errorf("the terminal shows %q, want only the prompt and a new line", out)
	}
	if after := termios(t, slave); after != before {
		t.Errorf("the terminal's settings changed from %+v to %+v", before, after)
	}
}

// However a secret prompt ends, the terminal gets its settings back and keeps them.
func TestSecretPromptRestoresTerminal(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		atPrompt func(t *testing.T, tty *os.File, signals chan<- os.Signal)
		typed    string // once the prompt shows
		status   int
		ok       bool
		reason   string
	}{
		"answer": {typed: "hunter2\r", ok: true},
		"read error": {
			// With nothing typed, a read that may not wait fails.
			atPrompt: func(t *testing.T, tty *os.File, _ chan<- os.Signal) {
				if err := unix.SetNonblock(int(tty.Fd()), true); err != nil { //nolint:gosec // a descriptor number fits an int
					t.Error(err)
				}
			},
			status: StatusFailed,
			reason: "no answer",
		},
		"too long": {
			// A terminal bounds one line below maxLine, but Ctrl-D passes on what is typed so far.
			typed:  strings.Repeat(strings.Repeat("x", 512)+"\x04", maxLine/512) + "x\r",
			status: StatusFailed,
			reason: "too long",
		},
		"Ctrl-C": {
			atPrompt: func(_ *testing.T, _ *os.File, signals chan<- os.Signal) { signals <- syscall.SIGINT },
			status:   StatusInterrupted,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for range 20 {
				term, slave := ptytest.Open(t)
				// Ends a read that Ctrl-C left waiting, before the terminal is closed under it.
				t.Cleanup(func() { term.Type("\r") })
				before := termios(t, slave)
				signals := make(chan os.Signal, 1)
				prompted, ended := make(chan struct{}), make(chan struct{})
				var (
					errOut bytes.Buffer
					status int
					ok     bool
				)
				go func() {
					defer close(ended)
					c := &Client{Stdin: slave, Stderr: &errOut, Stdout: promptHook{slave, func() {
						if tc.atPrompt != nil {
							tc.atPrompt(t, slave, signals)
						}
						close(prompted)
					}}}
					_, status, ok = c.answer(bufio.NewReader(slave), true, secretPrompt, signals)
				}()
				<-prompted
				term.Type(tc.typed)
				<-ended
				if ok != tc.ok || status != tc.status || !strings.Contains(errOut.String(), tc.reason) {
					t.Fatalf("%v, status %d, %q", ok, status, errOut.String())
				}
				// Nothing the prompt left running may change the terminal later.
				for range 20 {
					if after := termios(t, slave); after != before {
						t.Fatalf("the terminal's settings changed from %+v to %+v", before, after)
					}
					time.Sleep(time.Millisecond)
				}
			}
		})
	}
}

// Leaving the terminal's settings alone is the only way readHidden differs from term.ReadPassword.
func TestReadHiddenReadsAsReadPassword(t *testing.T) {
	t.Parallel()
	for _, keys := range []string{
		"hunter2\r", "\r", "caf\u00e9 \u20ac\r", "a\x7fb\r", // Delete, which the terminal handles
		"ab\bc\r", "\b\bx\r", // Backspace, which it passes on
		"\x04ab\x04c\r", // Ctrl-D
	} {
		term, slave := ptytest.Open(t)
		fd := int(slave.Fd()) //nolint:gosec // a descriptor number fits an int
		restore, err := hideInput(fd)
		if err != nil {
			t.Fatal(err)
		}
		term.Type(keys)
		want, err := xterm.ReadPassword(fd)
		if err != nil {
			t.Fatal(err)
		}
		term.Type(keys)
		got, err := readHidden(fd)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%q: read %q, %v, want %q", keys, got, err, want)
		}
		restore()
	}
}
