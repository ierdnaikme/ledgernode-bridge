//go:build fakebank

package main

import (
	"bytes"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/ptytest"
)

// syncBuffer collects a process's output for a test to read while it runs.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func (s *syncBuffer) waitFor(t *testing.T, text string, count int) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for strings.Count(s.String(), text) < count {
		if time.Now().After(deadline) {
			t.Fatalf("waited for %d of %q; got %q", count, text, s.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// startServe runs `lnbridge serve` with its control socket in a new directory, and returns the
// environment for clients and front's log.
func startServe(t *testing.T, extra ...string) ([]string, *syncBuffer) {
	t.Helper()
	env := serveEnv(t, extra...)
	log, _ := runServe(t, env)
	return env, log
}

// serveEnv is the environment of a `serve` whose control socket and data are in a new directory.
func serveEnv(t *testing.T, extra ...string) []string {
	t.Helper()
	_, env := self(t)
	dir, err := os.MkdirTemp("/tmp", "lnb-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	env = append(env, "LNB_TEST_CONTROL_DIR="+dir+"/c", "LNB_TEST_LISTEN=any",
		"LNB_TEST_DATA="+dir+"/data", "LNB_TEST_IDENTITY="+dir+"/identity")
	env = append(env, serveSettings()...)
	return append(env, extra...)
}

// runServe starts `lnbridge serve` with env, waits until it is ready, and returns its log and a
// function that stops it and waits for it to end.
func runServe(t *testing.T, env []string) (*syncBuffer, func()) {
	t.Helper()
	exe, _ := self(t)
	cmd := exec.Command(exe, "serve") //nolint:gosec,noctx // the test binary itself, stopped below
	cmd.Env = env
	log := &syncBuffer{}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			_ = cmd.Wait()
		})
	}
	t.Cleanup(stop)
	log.waitFor(t, "front: ready", 1)
	return log, stop
}

func client(t *testing.T, env []string, args ...string) *ptytest.Terminal {
	t.Helper()
	exe, _ := self(t)
	cmd := exec.Command(exe, args...) //nolint:gosec,noctx // the test binary itself; the terminal ends it
	cmd.Env = env
	return ptytest.Start(t, cmd)
}

// A command driven through a terminal: an echoed answer shows, a secret doesn't, Ctrl-C ends the
// command, and the vault process ends with it since nothing else runs.
func TestTerminalCommandAndCtrlC(t *testing.T) {
	t.Parallel()
	env, log := startServe(t)
	term := client(t, env, "test-echo")
	term.Expect("Name: $")
	term.Type("Ada Lovelace\r")
	term.Expect("Passphrase: $")
	term.Type("correct horse battery\r")
	term.Expect(`got "Ada Lovelace" and a secret of 21 bytes`)
	if out := term.Output(); !strings.Contains(out, "Name: Ada Lovelace") || strings.Contains(out, "correct horse") {
		t.Fatalf("the terminal shows %q: the name must echo, the secret must not", out)
	}
	// Control: the command keeps running while the terminal keeps typing.
	term.Expect("> $")
	term.Type("first\r")
	term.Expect("echo first")
	if strings.Contains(log.String(), "the vault process ended\n") {
		t.Fatal("the vault process ended while its command ran")
	}
	term.Type("\x03")
	if status := term.Wait(); status != 130 {
		t.Fatalf("Ctrl-C: status %d, terminal %q", status, term.Output())
	}
	log.waitFor(t, "the vault process ended", 1)

	// The next command starts a new process; ended by its own end, it exits 0.
	term = client(t, env, "test-echo")
	term.Expect("Name: $")
	term.Type("x\r")
	term.Expect("Passphrase: $")
	term.Type("y\r")
	term.Expect("> $")
	term.Type("quit\r")
	if status := term.Wait(); status != 0 || !strings.Contains(term.Output(), "bye") {
		t.Fatalf("quit: status %d, terminal %q", status, term.Output())
	}
	log.waitFor(t, "the vault process ended", 2)
}

// Ctrl-C during a no-echo prompt restores echo: the next line typed shows again.
func TestCtrlCDuringSecretRestoresEcho(t *testing.T) {
	t.Parallel()
	env, log := startServe(t)
	exe, _ := self(t)
	// A shell is the simplest way to see the terminal's state after the client ends. Its trap keeps
	// it alive through the Ctrl-C, which reaches the whole foreground group, and its child still gets
	// the signal's default handling.
	cmd := exec.Command("/bin/sh", "-c", `trap true INT; "$0" test-echo; echo "status $?"; stty -a`, exe) //nolint:gosec,noctx // the test binary
	cmd.Env = env
	term := ptytest.Start(t, cmd)
	term.Expect("Name: $")
	term.Type("x\r")
	term.Expect("Passphrase: $")
	term.Type("\x03")
	if status := term.Wait(); status != 0 {
		t.Fatalf("shell: %d, %q", status, term.Output())
	}
	out := term.Output()
	if !strings.Contains(out, "status 130") {
		t.Fatalf("terminal %q", out)
	}
	// stty -a separates its settings with spaces, or puts one per line when the terminal reports no
	// width (GitHub's runners), so it is read as words.
	words := strings.FieldsFunc(out, func(r rune) bool { return r == ' ' || r == '\r' || r == '\n' || r == ';' })
	if !slices.Contains(words, "echo") || slices.Contains(words, "-echo") {
		t.Fatalf("echo not restored: %q", out)
	}
	log.waitFor(t, "the vault process ended", 1)
}

// A second command while one runs is refused, and the terminal shows why.
func TestSecondTerminalCommandRefused(t *testing.T) {
	t.Parallel()
	env, log := startServe(t)
	first := client(t, env, "test-wait")
	first.Expect("waiting")
	second := client(t, env, "test-echo")
	if status := second.Wait(); status != 1 || !strings.Contains(second.Output(), "another command is running: test-wait") {
		t.Fatalf("second: status %d, %q", status, second.Output())
	}
	first.Type("\x03")
	if status := first.Wait(); status != 130 {
		t.Fatalf("first: %d", status)
	}
	log.waitFor(t, "the vault process ended", 1)
}
