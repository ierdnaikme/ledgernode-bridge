// Package ptytest opens pseudo-terminals for tests that drive terminal commands as a person would:
// with a terminal, echo, and Ctrl-C.
package ptytest

import (
	"bytes"
	"os"
	"os/exec"
	"regexp"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Terminal is a pseudo-terminal as a person uses it, with a command (Start) or the test itself (Open)
// on its far side.
type Terminal struct {
	t      *testing.T
	master *os.File
	cmd    *exec.Cmd

	mu     sync.Mutex
	output bytes.Buffer
	closed chan struct{}
}

// Open returns a new pseudo-terminal and its far side, the file a command would have as its standard
// input and output. It is for tests that run the code which uses the terminal in their own process.
func Open(t *testing.T) (*Terminal, *os.File) {
	t.Helper()
	master, slave, err := open()
	if err != nil {
		t.Fatalf("pseudo-terminal: %v", err)
	}
	term := &Terminal{t: t, master: master, closed: make(chan struct{})}
	go term.read()
	t.Cleanup(func() {
		_ = slave.Close()
		_ = master.Close()
	})
	return term, slave
}

// Start runs cmd with a new pseudo-terminal as its controlling terminal and its standard input,
// output and error.
func Start(t *testing.T, cmd *exec.Cmd) *Terminal {
	t.Helper()
	master, slave, err := open()
	if err != nil {
		t.Fatalf("pseudo-terminal: %v", err)
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		_ = master.Close()
		_ = slave.Close()
		t.Fatalf("start: %v", err)
	}
	_ = slave.Close()
	term := &Terminal{t: t, master: master, cmd: cmd, closed: make(chan struct{})}
	go term.read()
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		_ = master.Close()
	})
	return term
}

func (term *Terminal) read() {
	defer close(term.closed)
	buf := make([]byte, 4096)
	for {
		n, err := term.master.Read(buf)
		term.mu.Lock()
		term.output.Write(buf[:n])
		term.mu.Unlock()
		if err != nil {
			return
		}
	}
}

// Output is everything the command has written so far, echo included.
func (term *Terminal) Output() string {
	term.mu.Lock()
	defer term.mu.Unlock()
	return term.output.String()
}

// Expect waits until the output matches pattern.
func (term *Terminal) Expect(pattern string) {
	term.t.Helper()
	re := regexp.MustCompile(pattern)
	deadline := time.Now().Add(20 * time.Second)
	for !re.MatchString(term.Output()) {
		if time.Now().After(deadline) {
			term.t.Fatalf("waited for %q; the terminal shows %q", pattern, term.Output())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Type writes keys to the terminal, as typed: "\r" is Return, "\x03" is Ctrl-C.
func (term *Terminal) Type(keys string) {
	term.t.Helper()
	if _, err := term.master.Write([]byte(keys)); err != nil {
		term.t.Fatalf("type: %v", err)
	}
}

// Wait waits for the command to exit and returns its exit status; a command killed by a signal
// returns -1.
func (term *Terminal) Wait() int {
	term.t.Helper()
	done := make(chan struct{})
	go func() { _ = term.cmd.Wait(); close(done) }()
	select {
	case <-done: // the exit status is read below
	case <-time.After(30 * time.Second):
		term.t.Fatalf("the command did not exit; the terminal shows %q", term.Output())
	}
	// Let the last output arrive.
	select {
	case <-term.closed:
	case <-time.After(time.Second):
	}
	return term.cmd.ProcessState.ExitCode()
}
