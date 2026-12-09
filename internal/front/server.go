// Package front is the process that never stops (spec/api.md): it serves the phone API on 8787, and
// hands each admin connection on 8788 and 8789, unread, to the vault process. It holds no vault key.
//
// The request rules of spec/api.md, section 1 that don't need the vault are here, for front's port
// and for the admin page that the vault process serves.
package front

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
)

// Server timeouts. There is no write timeout: a download's deadline moves with its progress, and a
// total would cut a slow phone short.
const (
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 30 * time.Second
	idleTimeout       = 2 * time.Minute
	maxHeaderBytes    = 16 << 10
)

// Addrs are the addresses front listens on.
type Addrs struct {
	Phone, Admin, AdminLoopback string
}

// DefaultAddrs are the container's ports, on every address of its private network.
var DefaultAddrs = Addrs{Phone: ":8787", Admin: ":8788", AdminLoopback: ":8789"}

// AdminHandover passes one admin connection, unread, to the vault process with the port it came on.
// The file is the caller's copy, closed after it returns. On an error front answers the connection
// itself.
type AdminHandover func(ctx context.Context, conn *os.File, port Port) error

// Refused is an AdminHandover error for a limit (spec/api.md, section 6): front answers 429 with
// Retry-After instead of handing the connection over.
type Refused struct{ RetryAfter time.Duration }

func (r *Refused) Error() string { return "an admin limit is reached" }

// Front is the always-on server.
type Front struct {
	Settings Settings
	Phone    http.Handler  // 8787
	Admin    AdminHandover // 8788 and 8789
	// Unavailable answers an admin connection front could not hand over, and closes it.
	Unavailable http.Handler
	// SetUp reports whether a vault exists. Until it does, front answers every admin connection
	// itself with the fixed setup page, and starts no vault process for it.
	SetUp   func() bool
	Traffic *Traffic
	Log     *log.Logger

	mu    sync.Mutex
	addrs map[Port]net.Addr
}

// Listen opens front's listeners: 8789 only with LNB_ADMIN_LOOPBACK=1.
func (f *Front) Listen(a Addrs) (map[Port]net.Listener, error) {
	want := map[Port]string{PhonePort: a.Phone, AdminPort: a.Admin}
	if f.Settings.AdminLoopback {
		want[AdminLoopbackPort] = a.AdminLoopback
	}
	lns := map[Port]net.Listener{}
	for port, addr := range want {
		ln, err := new(net.ListenConfig).Listen(context.Background(), "tcp", addr)
		if err != nil {
			for _, l := range lns {
				_ = l.Close()
			}
			return nil, fmt.Errorf("front: listen on %d: %w", port, err)
		}
		lns[port] = ln
	}
	f.mu.Lock()
	f.addrs = map[Port]net.Addr{}
	for p, l := range lns {
		f.addrs[p] = l.Addr()
	}
	f.mu.Unlock()
	return lns, nil
}

// Addr is where a port listens, once Listen has run.
func (f *Front) Addr(p Port) net.Addr {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.addrs[p]
}

// Serve serves the listeners until ctx ends.
func (f *Front) Serve(ctx context.Context, lns map[Port]net.Listener) error {
	var wg sync.WaitGroup
	errs := make(chan error, len(lns))
	phoneHandler := f.Phone
	if f.Traffic != nil && phoneHandler != nil {
		base := phoneHandler
		phoneHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host == f.Settings.PhoneHost {
				if _, err := ClientKey(f.Settings, PhonePort, r.Header); err == nil {
					f.Traffic.Record(PhonePort)
				}
			}
			base.ServeHTTP(w, r)
		})
	}
	phone := newPhoneServer(ctx, phoneHandler, f.Log)
	for port, ln := range lns {
		if port == PhonePort {
			wg.Go(func() {
				if err := phone.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
					errs <- err
				}
			})
			continue
		}
		wg.Go(func() { f.serveAdmin(ctx, ln, port) })
	}
	<-ctx.Done()
	for port, ln := range lns {
		if port != PhonePort {
			_ = ln.Close()
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = phone.Shutdown(shutdown)
	wg.Wait()
	close(errs)
	return <-errs
}

// newPhoneServer is 8787's server. Its read timeout bounds reading a request, never a download's
// body.
func newPhoneServer(ctx context.Context, h http.Handler, logger *log.Logger) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          logger, // net/http logs no request header
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
}

// serveAdmin hands every connection over unread.
func (f *Front) serveAdmin(ctx context.Context, ln net.Listener, port Port) {
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			f.logf("admin port %d: %v", port, err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		wg.Go(func() { f.handAdmin(ctx, conn, port) })
	}
}

func (f *Front) handAdmin(ctx context.Context, conn net.Conn, port Port) {
	if port == AdminPort && f.Traffic != nil {
		f.Traffic.Record(AdminPort)
	}
	if f.SetUp != nil && !f.SetUp() {
		f.answerSelf(conn, port, setupPage(f.Settings.Container()))
		return
	}
	type filer interface {
		File() (*os.File, error)
	}
	fc, ok := conn.(filer)
	if !ok {
		_ = conn.Close()
		return
	}
	file, err := fc.File()
	if err != nil {
		f.logf("admin port %d: %v", port, err)
		_ = conn.Close()
		return
	}
	err = errors.New("no admin page")
	if f.Admin != nil {
		err = f.Admin(ctx, file, port)
	}
	_ = file.Close()
	if err == nil {
		_ = conn.Close()
		return
	}
	var refused *Refused
	if errors.As(err, &refused) {
		f.answerSelf(conn, port, tooManyPage(refused.RetryAfter))
		return
	}
	f.logf("admin port %d: %v", port, err)
	f.answerSelf(conn, port, f.Unavailable)
}

// answerSelf answers one request on a connection front kept, and closes it. A Host that is not the
// port's name answers 403 forbidden_host, as on every port (spec/api.md, section 1).
func (f *Front) answerSelf(conn net.Conn, port Port, h http.Handler) {
	if h == nil {
		h = http.HandlerFunc(unavailablePage)
	}
	page := h
	s := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !HostAllowed(f.Settings, port, r.Host, r.Method, r.URL.Path) {
				WriteError(w, api.ForbiddenHost)
				return
			}
			page.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          f.Log,
	}
	s.SetKeepAlivesEnabled(false)
	ln := &oneConn{conn: conn, done: make(chan struct{})}
	_ = s.Serve(ln)
}

// unavailablePage is front's own answer on an admin port when the vault process can't take the
// connection.
func unavailablePage(w http.ResponseWriter, _ *http.Request) {
	SetHeaders(w.Header())
	body := "<!doctype html><title>Bridge</title><p>Bridge's admin page is not available right now. Try again in a minute.</p>\n"
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte(body))
}

// setupPage is front's one fixed page on the admin ports before `lnbridge setup` (spec/operations.md,
// section 3). It is the same for every request and says only how to set Bridge up, in the container
// named container.
func setupPage(container string) http.Handler {
	body := []byte(setupBody(container))
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		SetHeaders(w.Header())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write(body)
	})
}

// setupBody is the setup page. The name is checked when the settings are read, so it needs no escaping.
func setupBody(container string) string {
	return "<!doctype html><title>Bridge</title><p>Bridge is not set up yet. On the machine that runs it, " +
		"run <code>docker exec -it " + container + " lnbridge setup</code> in a terminal, then open this page again.</p>\n"
}

// tooManyPage is front's own answer on an admin port when a limit is reached.
func tooManyPage(wait time.Duration) http.Handler {
	secs := max(int((wait+time.Second-1)/time.Second), 1)
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		SetHeaders(w.Header())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = fmt.Fprintf(w, "<!doctype html><title>Bridge</title><p>Too many requests. Try again in %d seconds.</p>\n", secs)
	})
}

func (f *Front) logf(format string, a ...any) {
	if f.Log != nil {
		f.Log.Printf(format, a...)
	}
}

// oneConn is a listener that yields one connection, then waits until that connection is closed.
type oneConn struct {
	mu   sync.Mutex
	conn net.Conn
	done chan struct{}
	once sync.Once
}

func (l *oneConn) Accept() (net.Conn, error) {
	l.mu.Lock()
	c := l.conn
	l.conn = nil
	l.mu.Unlock()
	if c != nil {
		return &closeNotify{Conn: c, closed: l.Close}, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneConn) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *oneConn) Addr() net.Addr { return &net.TCPAddr{} }

// closeNotify ends the one-connection listener when its connection closes.
type closeNotify struct {
	net.Conn
	closed func() error
}

func (c *closeNotify) Close() error {
	err := c.Conn.Close()
	_ = c.closed()
	return err
}
