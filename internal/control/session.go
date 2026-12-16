package control

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
)

// KindCommand is the link message that hands a command's connection to the vault process.
const KindCommand = "command"

// requestWait bounds how long the vault process waits for a client's request after the handover.
const requestWait = 10 * time.Second

// refusalWait bounds writing a refusal to a client that doesn't read.
const refusalWait = 2 * time.Second

// ErrClientGone ends a command whose client closed the connection: Ctrl-C, or a terminal that went away.
var ErrClientGone = errors.New("control: the terminal ended the command")

// Command runs one terminal command in the vault process and returns its exit status.
type Command func(s *Session) int

// Session is one command's connection, as the vault process sees it.
type Session struct {
	conn   net.Conn
	args   []string
	ctx    context.Context
	inputs chan []byte
}

// Args are the command's name and arguments.
func (s *Session) Args() []string { return s.args }

// Context ends when the command reaches its time limit, the client goes, or a rotation needs it to.
func (s *Session) Context() context.Context { return s.ctx }

// Print writes text to the terminal.
func (s *Session) Print(format string, a ...any) error {
	return s.write(TypeOutput, fmt.Appendf(nil, format, a...))
}

// Ask asks for a line, echoed.
func (s *Session) Ask(prompt string) (string, error) {
	b, err := s.ask(TypePrompt, prompt)
	return string(b), err
}

// AskSecret asks for a line without echo, such as a passphrase. The caller clears the bytes when done.
func (s *Session) AskSecret(prompt string) ([]byte, error) { return s.ask(TypeSecret, prompt) }

func (s *Session) ask(t byte, prompt string) ([]byte, error) {
	if err := s.write(t, []byte(prompt)); err != nil {
		return nil, err
	}
	select {
	case b, ok := <-s.inputs:
		if !ok {
			return nil, ErrClientGone
		}
		return b, nil
	case <-s.ctx.Done():
		return nil, context.Cause(s.ctx)
	}
}

func (s *Session) write(t byte, p []byte) error {
	if err := s.ctx.Err(); err != nil {
		return context.Cause(s.ctx)
	}
	return WriteFrame(s.conn, t, p)
}

// Handler returns the vault process's handler for a handed-over command connection. Each command runs
// as work of kind command: a second command while one runs is refused, and the reason is written to
// its terminal.
func Handler(life *vaultproc.Life, commands map[string]Command, logger *log.Logger) vaultproc.Handler {
	return func(m link.Message) link.Message {
		if m.File == nil {
			return vaultproc.Refuse(errors.New("no connection"))
		}
		conn, err := net.FileConn(m.File)
		_ = m.File.Close()
		if err != nil {
			return vaultproc.Refuse(err)
		}
		// Begin before answering, so that this process can't end between the answer and the command.
		w, err := life.Begin(vaultproc.KindCommand, "")
		if errors.Is(err, vaultproc.ErrRetired) {
			// Front still holds the connection and hands it to the next process.
			_ = conn.Close()
			return vaultproc.Refuse(err)
		}
		if err != nil {
			finish(conn, StatusFailed, "lnbridge: "+err.Error())
			return link.Message{Kind: KindCommand}
		}
		go run(conn, w, commands, logger)
		return link.Message{Kind: KindCommand}
	}
}

// finish writes the exit frame and closes the connection. It doesn't wait for a request it hasn't
// read: on a Unix socket, data written before the close stays readable after it.
func finish(conn net.Conn, status byte, message string) {
	if message != "" {
		message += "\n"
	}
	_ = conn.SetWriteDeadline(time.Now().Add(refusalWait))
	_ = WriteFrame(conn, TypeExit, append([]byte{status}, message...))
	_ = conn.Close()
}

func run(conn net.Conn, w *vaultproc.Work, commands map[string]Command, logger *log.Logger) {
	defer w.End()
	ctx, cancel := context.WithCancelCause(w.Context())
	defer cancel(nil)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()

	_ = conn.SetReadDeadline(time.Now().Add(requestWait))
	t, p, err := ReadFrame(conn)
	if err != nil || t != TypeRequest {
		finish(conn, StatusUsage, "lnbridge: no command")
		return
	}
	args, err := DecodeRequest(p)
	if err != nil {
		finish(conn, StatusUsage, "lnbridge: malformed command")
		return
	}
	w.Rename(args[0])
	cmd := commands[args[0]]
	if cmd == nil {
		finish(conn, StatusUsage, fmt.Sprintf("lnbridge: unknown command %q", args[0]))
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	if ctx.Err() != nil {
		_ = conn.Close()
		return
	}

	s := &Session{conn: conn, args: args, ctx: ctx, inputs: make(chan []byte)}
	go func() {
		defer close(s.inputs)
		for {
			t, p, err := ReadFrame(conn)
			if err != nil || t != TypeInput {
				// Ctrl-C, a closed terminal, or a client that broke the protocol ends the command.
				cancel(ErrClientGone)
				return
			}
			select {
			case s.inputs <- p:
			case <-ctx.Done():
				return
			}
		}
	}()
	status := cmd(s)
	if status < 0 || status > 255 {
		status = StatusFailed
	}
	if cause := context.Cause(ctx); ctx.Err() != nil {
		if logger != nil {
			logger.Printf("command %s ended: %v", args[0], cause)
		}
		if errors.Is(cause, ErrClientGone) {
			_ = conn.Close()
			return
		}
		finish(conn, StatusFailed, "lnbridge: "+args[0]+" stopped: "+reason(cause))
		return
	}
	finish(conn, byte(status), "") //nolint:gosec // checked above
}

// reason says why work ended, for the terminal.
func reason(cause error) string {
	switch {
	case errors.Is(cause, vaultproc.ErrDeadline):
		return "it reached its time limit"
	case errors.Is(cause, vaultproc.ErrRotating):
		return "a rotation needed the vault"
	default:
		return cause.Error()
	}
}
