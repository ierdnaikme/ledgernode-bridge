// Package link carries messages between front and the vault process over a Unix socketpair.
//
// Each message is one frame: a 4-byte big-endian length, then the payload (a kind, an id and a body).
// A message may carry one open file, passed with SCM_RIGHTS: the vault process receives admin-page and
// terminal connections this way, unread by front. Bulk data never crosses the link; the vault process
// writes files and front reads them.
package link

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// MaxPayload is the largest payload a frame may carry. The largest request body front passes on is
// 64 KiB (the admin page's, spec/api.md, section 2); the rest leaves room for the kind and the id.
const MaxPayload = 256 << 10

// maxKind is the longest kind a message may name.
const maxKind = 32

// oobFiles is how many descriptors one read makes room for. A message carries at most one, but a
// receiver that makes room for one only has the rest cut off, and macOS then leaves them open
// somewhere: room for several lets Receive take them all, close them and refuse the frame.
const oobFiles = 8

// headerLen is the frame header: the payload's length.
const headerLen = 4

// ErrProtocol reports a frame the link refuses. The link can't be used after it.
var ErrProtocol = errors.New("link: malformed message")

// Message is one message on the link.
type Message struct {
	// Kind names what the message asks or answers: 1 to 32 bytes, printable ASCII.
	Kind string
	// ID pairs an answer with its request. The sender chooses it.
	ID uint64
	// Body is the message's content, at most MaxPayload less the kind and id.
	Body []byte
	// File, when set, is passed to the peer as a new descriptor. Send leaves the sender's copy open;
	// Receive hands the receiver a file it must close.
	File *os.File
}

// Link is one end of a socketpair. Send may be called from several goroutines; Receive from one.
type Link struct {
	conn *net.UnixConn
	mu   sync.Mutex // serialises Send
	oob  []byte     // Receive's buffer for ancillary data
}

// Pair makes a connected socketpair whose descriptors are closed on exec. The caller passes one end to
// a child process (os/exec duplicates it without close-on-exec) and wraps the other with New.
func Pair() (*os.File, *os.File, error) {
	// Hold the fork lock so a concurrent exec can't inherit the descriptors before they are marked.
	syscall.ForkLock.RLock()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err == nil {
		unix.CloseOnExec(fds[0])
		unix.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, fmt.Errorf("link: socketpair: %w", err)
	}
	return os.NewFile(uintptr(fds[0]), "link"), os.NewFile(uintptr(fds[1]), "link"), nil
}

// New wraps one end of a socketpair. It takes over f: f is closed whether or not New succeeds.
func New(f *os.File) (*Link, error) {
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil { //nolint:gosec // a descriptor number fits an int
		return nil, fmt.Errorf("link: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return nil, errors.New("link: not a socket")
	}
	c, err := net.FileConn(f)
	if err != nil {
		return nil, fmt.Errorf("link: %w", err)
	}
	u, ok := c.(*net.UnixConn)
	if !ok {
		_ = c.Close()
		return nil, errors.New("link: not a Unix socket")
	}
	return &Link{conn: u, oob: make([]byte, unix.CmsgSpace(4*oobFiles))}, nil
}

// Close closes the link. The peer's next Receive returns io.EOF.
func (l *Link) Close() error { return l.conn.Close() }

// Send writes one message, with its file if it has one.
func (l *Link) Send(m Message) error {
	frame, err := encode(m)
	if err != nil {
		return err
	}
	var oob []byte
	if m.File != nil {
		oob = unix.UnixRights(int(m.File.Fd())) //nolint:gosec // a descriptor number fits an int
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	// The file goes with the first bytes of the frame. A stream socket may take fewer bytes than
	// offered; the rest follows as plain data.
	n, _, err := l.conn.WriteMsgUnix(frame, oob, nil)
	if err != nil {
		return fmt.Errorf("link: send: %w", err)
	}
	if n < len(frame) {
		if _, err := l.conn.Write(frame[n:]); err != nil {
			return fmt.Errorf("link: send: %w", err)
		}
	}
	return nil
}

// Receive reads the next message. It returns io.EOF when the peer has closed the link, and an error
// wrapping ErrProtocol for a frame it refuses; after any error the link must be closed.
func (l *Link) Receive() (Message, error) {
	var files []int
	fail := func(err error) (Message, error) {
		for _, fd := range files {
			_ = unix.Close(fd)
		}
		return Message{}, err
	}
	var header [headerLen]byte
	if err := l.readFull(header[:], &files, true); err != nil {
		return fail(err)
	}
	n := binary.BigEndian.Uint32(header[:])
	if n > MaxPayload {
		return fail(fmt.Errorf("%w: payload of %d bytes", ErrProtocol, n))
	}
	payload := make([]byte, n)
	if err := l.readFull(payload, &files, false); err != nil {
		return fail(err)
	}
	if len(files) > 1 {
		return fail(fmt.Errorf("%w: %d files", ErrProtocol, len(files)))
	}
	m, err := decode(payload)
	if err != nil {
		return fail(err)
	}
	if len(files) == 1 {
		m.File = os.NewFile(uintptr(files[0]), "link-file")
	}
	return m, nil
}

// readFull reads exactly len(buf) bytes, never more, so it never reads into the next frame (and never
// drops the file that travels with it). Files that arrive are added to files.
func (l *Link) readFull(buf []byte, files *[]int, first bool) error {
	for off := 0; off < len(buf); {
		n, oobn, flags, _, err := l.conn.ReadMsgUnix(buf[off:], l.oob)
		if oobn > 0 {
			fds, perr := parseRights(l.oob[:oobn])
			*files = append(*files, fds...)
			if perr != nil {
				return perr
			}
		}
		if flags&unix.MSG_CTRUNC != 0 {
			return fmt.Errorf("%w: more than %d files", ErrProtocol, oobFiles)
		}
		off += n
		if err != nil {
			if errors.Is(err, io.EOF) {
				if off == 0 && first {
					return io.EOF
				}
				return fmt.Errorf("%w: frame cut short", ErrProtocol)
			}
			return fmt.Errorf("link: receive: %w", err)
		}
		if n == 0 {
			if off == 0 && first {
				return io.EOF
			}
			return fmt.Errorf("%w: frame cut short", ErrProtocol)
		}
	}
	return nil
}

func parseRights(oob []byte) ([]int, error) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProtocol, err)
	}
	var fds []int
	for i := range msgs {
		got, err := unix.ParseUnixRights(&msgs[i])
		if err != nil {
			return fds, fmt.Errorf("%w: %w", ErrProtocol, err)
		}
		for _, fd := range got {
			unix.CloseOnExec(fd)
		}
		fds = append(fds, got...)
	}
	return fds, nil
}

// encode lays out a frame: length, then kind length, kind, id and body.
func encode(m Message) ([]byte, error) {
	if err := checkKind(m.Kind); err != nil {
		return nil, err
	}
	payload := 1 + len(m.Kind) + 8 + len(m.Body)
	if payload > MaxPayload {
		return nil, fmt.Errorf("link: message %q of %d bytes is above %d", m.Kind, payload, MaxPayload)
	}
	b := make([]byte, 0, headerLen+payload)
	b = binary.BigEndian.AppendUint32(b, uint32(payload)) //nolint:gosec // at most MaxPayload
	b = append(b, byte(len(m.Kind)))                      //nolint:gosec // checkKind allows at most 32
	b = append(b, m.Kind...)
	b = binary.BigEndian.AppendUint64(b, m.ID)
	return append(b, m.Body...), nil
}

func decode(p []byte) (Message, error) {
	if len(p) < 1 {
		return Message{}, fmt.Errorf("%w: empty payload", ErrProtocol)
	}
	k := int(p[0])
	if len(p) < 1+k+8 {
		return Message{}, fmt.Errorf("%w: payload too short", ErrProtocol)
	}
	m := Message{Kind: string(p[1 : 1+k]), ID: binary.BigEndian.Uint64(p[1+k : 1+k+8])}
	if err := checkKind(m.Kind); err != nil {
		return Message{}, fmt.Errorf("%w: %w", ErrProtocol, err)
	}
	if rest := p[1+k+8:]; len(rest) > 0 {
		m.Body = rest
	}
	return m, nil
}

func checkKind(k string) error {
	if k == "" || len(k) > maxKind {
		return fmt.Errorf("link: kind of %d bytes", len(k))
	}
	for i := range len(k) {
		if k[i] < 0x21 || k[i] > 0x7e {
			return fmt.Errorf("link: kind %q is not printable ASCII", k)
		}
	}
	return nil
}
