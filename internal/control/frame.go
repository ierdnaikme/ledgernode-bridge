// Package control is the control socket that terminal commands use to reach the running container
// (spec/operations.md, section 4), and the small framed protocol spoken on it.
//
// `docker exec -it bridge lnbridge <command>` starts a client in the container. The client connects to
// a Unix socket in a tmpfs directory that only the container's user can open. Front accepts the
// connection and hands it, unread, to the vault process, which runs the command: it sends output and
// prompts, the client answers prompts from its terminal (without echo for a secret), and the vault
// process ends with an exit status. The commands that need no key (status, revoke-phone, backup) never
// use the socket: they run in the client process itself.
//
// Each frame is a 4-byte big-endian length, then a type byte and the payload.
package control

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// Frame types.
const (
	// From the client.
	TypeRequest byte = 'R' // the command and its arguments, each ended by a zero byte
	TypeInput   byte = 'I' // a line typed in answer to a prompt, without its line end

	// From the vault process.
	TypeOutput byte = 'O' // text for the terminal
	TypePrompt byte = 'P' // ask for a line; the payload is the prompt
	TypeSecret byte = 'S' // ask for a line without echo; the payload is the prompt
	TypeExit   byte = 'X' // the command ended: one byte of exit status, then a message for the terminal
)

// MaxPayload is the largest payload of a frame.
const MaxPayload = 64 << 10

// maxArgs bounds a request's arguments.
const maxArgs = 32

// ErrFrame reports a frame that breaks the protocol.
var ErrFrame = errors.New("control: malformed frame")

// WriteFrame writes one frame.
func WriteFrame(w io.Writer, t byte, payload []byte) error {
	if len(payload) > MaxPayload {
		return fmt.Errorf("control: payload of %d bytes", len(payload))
	}
	b := make([]byte, 0, 5+len(payload))
	b = binary.BigEndian.AppendUint32(b, uint32(1+len(payload))) //nolint:gosec // at most MaxPayload+1
	b = append(b, t)
	b = append(b, payload...)
	_, err := w.Write(b)
	return err
}

// ReadFrame reads one frame. It returns io.EOF only when the stream ends between frames.
func ReadFrame(r io.Reader) (byte, []byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil, fmt.Errorf("%w: cut short", ErrFrame)
		}
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n < 1 || n > MaxPayload+1 {
		return 0, nil, fmt.Errorf("%w: length %d", ErrFrame, n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, nil, fmt.Errorf("%w: cut short", ErrFrame)
	}
	return b[0], b[1:], nil
}

// EncodeRequest lays out a request's arguments.
func EncodeRequest(args []string) ([]byte, error) {
	if len(args) == 0 || len(args) > maxArgs {
		return nil, fmt.Errorf("control: %d arguments", len(args))
	}
	var b []byte
	for _, a := range args {
		if a == "" || !utf8.ValidString(a) || bytes.IndexByte([]byte(a), 0) >= 0 {
			return nil, fmt.Errorf("control: argument %q", a)
		}
		b = append(b, a...)
		b = append(b, 0)
	}
	if len(b) > MaxPayload {
		return nil, errors.New("control: arguments too long")
	}
	return b, nil
}

// DecodeRequest reads a request's arguments.
func DecodeRequest(b []byte) ([]string, error) {
	if len(b) == 0 || b[len(b)-1] != 0 {
		return nil, fmt.Errorf("%w: request", ErrFrame)
	}
	parts := bytes.Split(b[:len(b)-1], []byte{0})
	if len(parts) > maxArgs {
		return nil, fmt.Errorf("%w: %d arguments", ErrFrame, len(parts))
	}
	args := make([]string, len(parts))
	for i, p := range parts {
		if len(p) == 0 || !utf8.Valid(p) {
			return nil, fmt.Errorf("%w: argument", ErrFrame)
		}
		args[i] = string(p)
	}
	return args, nil
}

// Exit statuses besides a command's own.
const (
	StatusOK          = 0
	StatusFailed      = 1
	StatusUsage       = 2
	StatusInterrupted = 130 // the shell's status for a command ended by Ctrl-C
)
