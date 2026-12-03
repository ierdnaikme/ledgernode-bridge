package adminweb

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/limits"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// KindAdmin is the link message kind for handing an admin TCP connection from front to the vault
// process; the body is the port number as decimal text.
const KindAdmin = "admin"

const (
	// maxBodyBytes is the body cap for /ui/... routes (spec/api.md, section 2).
	maxBodyBytes = 64 << 10

	loginCSRFPurpose = "admin-login"

	adminCSP = "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

	readHeaderTimeout = 10 * time.Second
	readTimeout       = 30 * time.Second
	idleTimeout       = 60 * time.Second
	maxHeaderBytes    = 16 << 10
)

// Config configures the vault process's admin web server.
type Config struct {
	Root     vaultfs.Root
	Settings front.Settings
	Life     *vaultproc.Life
	Asker    limits.Asker
	Now      func() time.Time
	Log      *log.Logger
}

// Server serves the admin page over connections handed in by front.
type Server struct {
	root     vaultfs.Root
	settings front.Settings
	life     *vaultproc.Life
	asker    limits.Asker
	now      func() time.Time
	log      *log.Logger

	csrf     bootCSRF
	sessions *sessionStore
	mux      *http.ServeMux

	ln     *chanListener
	http   *http.Server
	served chan struct{}
}

type (
	portKey    struct{}
	sessionKey struct{}
	clientKey  struct{}
)

// SessionFrom returns the authenticated admin session from a registered page handler's context.
func SessionFrom(ctx context.Context) *Session {
	s, _ := ctx.Value(sessionKey{}).(*Session)
	return s
}

// New creates an admin server and starts its background HTTP loop on the handed-connection listener.
func New(cfg Config) (*Server, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	csrf, err := newBootCSRF()
	if err != nil {
		return nil, err
	}
	s := &Server{
		root:     cfg.Root,
		settings: cfg.Settings,
		life:     cfg.Life,
		asker:    cfg.Asker,
		now:      cfg.Now,
		log:      cfg.Log,
		csrf:     csrf,
		sessions: newSessionStore(),
		mux:      http.NewServeMux(),
		ln:       newChanListener(),
		served:   make(chan struct{}),
	}
	s.mux.HandleFunc("GET /ui/", s.handleHome)
	s.mux.HandleFunc("GET /ui/login", s.handleLoginGet)
	s.mux.HandleFunc("POST /ui/login", s.handleLoginPost)
	s.mux.HandleFunc("POST /ui/logout", s.handleLogoutPost)

	s.http = &http.Server{
		Handler:           s.wrap(s.mux),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          cfg.Log,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if pc, ok := c.(*portConn); ok {
				return context.WithValue(ctx, portKey{}, pc.port)
			}
			return ctx
		},
	}
	go func() {
		defer close(s.served)
		if err := s.http.Serve(s.ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			s.logf("admin server: %v", err)
		}
	}()
	return s, nil
}

// Register adds an authenticated handler under /ui/ for later phases. Requests reach h only after
// Host, headers, client address, Origin (on changes), session and CSRF checks have passed.
func (s *Server) Register(pattern string, h http.Handler) {
	s.mux.Handle(pattern, s.requireSession(h))
}

// Handler returns the HTTP handler for a fixed port, for unit tests.
func (s *Server) Handler(port front.Port) http.Handler {
	base := s.wrap(s.mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), portKey{}, port)))
	})
}

// Handle is the vaultproc.Server link handler for KindAdmin. It runs on the server's receiving
// goroutine, so it never blocks.
func (s *Server) Handle(m link.Message) link.Message {
	if m.File == nil {
		return link.Message{Kind: vaultproc.KindError, Body: []byte("no connection")}
	}
	port, err := parsePort(m.Body)
	if err != nil {
		_ = m.File.Close()
		return link.Message{Kind: vaultproc.KindError, Body: []byte(err.Error())}
	}
	if err := s.life.PageRequest(); err != nil {
		_ = m.File.Close()
		return vaultproc.Refuse(err)
	}
	conn, err := net.FileConn(m.File)
	_ = m.File.Close()
	if err != nil {
		return link.Message{Kind: vaultproc.KindError, Body: []byte(err.Error())}
	}
	pc := &portConn{
		Conn: conn,
		port: port,
		onClose: func() {
			if s.asker != nil {
				_ = limits.ReportAdminClosed(s.asker)
			}
		},
	}
	if !s.ln.push(pc) {
		_ = pc.Close()
		return link.Message{Kind: vaultproc.KindRetired}
	}
	return link.Message{Kind: KindAdmin}
}

// Shutdown drains in-flight admin HTTP requests, closes idle connections, and clears all sessions.
func (s *Server) Shutdown(ctx context.Context) error {
	_ = s.ln.Close()
	err := s.http.Shutdown(ctx)
	<-s.served
	s.sessions.clear()
	return err
}

func parsePort(body []byte) (front.Port, error) {
	n, err := strconv.Atoi(string(body))
	if err != nil {
		return 0, errors.New("bad port")
	}
	p := front.Port(n)
	if p != front.AdminPort && p != front.AdminLoopbackPort {
		return 0, errors.New("not an admin port")
	}
	return p, nil
}

// wrap applies spec/api.md section 1 rules to every admin request.
func (s *Server) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setAdminHeaders(w.Header())
		port, _ := r.Context().Value(portKey{}).(front.Port)
		if !front.HostAllowed(s.settings, port, r.Host, r.Method, r.URL.Path) {
			front.WriteError(w, api.ForbiddenHost)
			return
		}
		if front.DuplicateHeader(r) != "" {
			front.WriteError(w, api.InvalidRequest)
			return
		}
		ck, err := front.ClientKey(s.settings, port, r.Header)
		if err != nil {
			front.WriteError(w, api.InvalidRequest)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/ui/") && r.URL.Path != "/ui" {
			front.WriteError(w, api.NotFound)
			return
		}
		if r.URL.Path == "/ui" {
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				http.Redirect(w, r, "/ui/", http.StatusSeeOther)
				return
			}
			front.WriteError(w, api.NotFound)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
				front.WriteError(w, api.InvalidRequest)
				return
			}
		default:
			wantOrigin, ok := front.AdminOrigin(s.settings, port, r.Host)
			origins := r.Header.Values("Origin")
			if !ok || len(origins) != 1 || origins[0] != wantOrigin {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			if r.ContentLength > maxBodyBytes {
				front.WriteError(w, api.PayloadTooLarge)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		}
		ctx := context.WithValue(r.Context(), clientKey{}, ck)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func setAdminHeaders(h http.Header) {
	front.SetHeaders(h)
	h.Set("Content-Security-Policy", adminCSP)
}

func (s *Server) currentSession(r *http.Request) (*Session, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return nil, false
	}
	sess, err := s.sessions.authenticate(c.Value)
	if err != nil {
		return nil, false
	}
	return sess, true
}

func (s *Server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.currentSession(r)
		if !ok {
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
				return
			}
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if err := r.ParseForm(); err != nil {
				var tooLarge *http.MaxBytesError
				if errors.As(err, &tooLarge) {
					front.WriteError(w, api.PayloadTooLarge)
					return
				}
				front.WriteError(w, api.InvalidRequest)
				return
			}
			if err := sess.verifyCSRF(r.PostFormValue("csrf_token")); err != nil {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, sess)))
	})
}

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/ui/" {
		front.WriteError(w, api.NotFound)
		return
	}
	sess, ok := s.currentSession(r)
	if !ok {
		if err := s.life.PageRequest(); err != nil {
			w.Header().Set("Connection", "close")
			front.WriteError(w, api.Unavailable)
			return
		}
		http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
		return
	}
	renderHTML(w, http.StatusOK, homeTmpl, homeData{CSRFToken: sess.CSRFToken})
}

func (s *Server) handleLoginGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.currentSession(r); ok {
		http.Redirect(w, r, "/ui/", http.StatusSeeOther)
		return
	}
	if err := s.life.PageRequest(); err != nil {
		w.Header().Set("Connection", "close")
		front.WriteError(w, api.Unavailable)
		return
	}
	s.renderLogin(w, http.StatusOK, "")
}

func (s *Server) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			front.WriteError(w, api.PayloadTooLarge)
			return
		}
		front.WriteError(w, api.InvalidRequest)
		return
	}
	if !s.verifyFormCSRF(r) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	ck, _ := r.Context().Value(clientKey{}).(string)
	if s.asker != nil {
		wait, err := limits.CheckSignIn(r.Context(), s.asker, ck)
		if err != nil {
			s.logf("sign-in limit check: %v", err)
			front.WriteError(w, api.Unavailable)
			return
		}
		if wait > 0 {
			secs := limits.RetryAfter(wait)
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			s.renderLogin(w, http.StatusTooManyRequests, fmt.Sprintf("Too many sign-in attempts. Try again in %d seconds.", secs))
			return
		}
	}

	// Wrap every sign-in attempt as work so a process that ran Argon2id on a typed passphrase
	// retires afterwards instead of going back to waiting (spec/operations.md, section 3).
	work, err := s.life.Begin(vaultproc.KindAdmin, "admin sign-in")
	if err != nil {
		w.Header().Set("Connection", "close")
		front.WriteError(w, api.Unavailable)
		return
	}
	passphrase := []byte(r.PostFormValue("passphrase"))
	defer wire.Wipe(passphrase)

	release, err := s.life.Argon2(r.Context(), vaultproc.FromPage)
	if err != nil {
		work.End()
		front.WriteError(w, api.Unavailable)
		return
	}
	cred, err := vault.PreparePassphrase(s.root, passphrase)
	release()
	if err != nil {
		if errors.Is(err, vault.ErrWrongCredential) {
			if s.asker != nil {
				_ = limits.ReportSignInFailure(s.asker, ck)
			}
			s.renderLogin(w, http.StatusUnauthorized, "That passphrase opens nothing.")
			flush(w)
			work.End()
			return
		}
		s.logf("sign-in: %v", err)
		front.WriteError(w, api.Unavailable)
		flush(w)
		work.End()
		return
	}
	defer wire.Wipe(cred.Secret)

	work.Rename("admin session")
	sessToken, _, err := s.sessions.create(work, cred.Secret)
	if err != nil {
		s.logf("create session: %v", err)
		front.WriteError(w, api.Unavailable)
		flush(w)
		work.End()
		return
	}
	clearHostCookie(w, formCSRFCookieName)
	setHostCookie(w, sessionCookieName, sessToken, int(vaultproc.DefaultLimits().AdminTotal/time.Second))
	http.Redirect(w, r, "/ui/", http.StatusSeeOther)
}

func (s *Server) handleLogoutPost(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.currentSession(r)
	if !ok {
		clearHostCookie(w, sessionCookieName)
		http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			front.WriteError(w, api.PayloadTooLarge)
			return
		}
		front.WriteError(w, api.InvalidRequest)
		return
	}
	if err := sess.verifyCSRF(r.PostFormValue("csrf_token")); err != nil {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	s.sessions.deleteByDigest(sess.digest)
	clearHostCookie(w, sessionCookieName)
	http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
	flush(w)
	sess.Work.End()
}

func (s *Server) verifyFormCSRF(r *http.Request) bool {
	c, err := r.Cookie(formCSRFCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	submitted := r.PostFormValue("csrf_token")
	if len(c.Value) != len(submitted) || subtle.ConstantTimeCompare([]byte(c.Value), []byte(submitted)) != 1 {
		return false
	}
	return s.csrf.verify(loginCSRFPurpose, submitted, s.now())
}

func (s *Server) renderLogin(w http.ResponseWriter, status int, errMsg string) {
	token, err := s.csrf.issue(loginCSRFPurpose, s.now(), formCSRFLifetime)
	if err != nil {
		s.logf("issue form CSRF: %v", err)
		front.WriteError(w, api.InternalError)
		return
	}
	setHostCookie(w, formCSRFCookieName, token, int(formCSRFLifetime/time.Second))
	renderHTML(w, status, loginTmpl, loginData{CSRFToken: token, Error: errMsg})
}

func (s *Server) logf(format string, a ...any) {
	if s.log != nil {
		s.log.Printf(format, a...)
	}
}

func flush(w http.ResponseWriter) {
	_ = http.NewResponseController(w).Flush()
}

type loginData struct {
	CSRFToken string
	Error     string
}

type homeData struct {
	CSRFToken string
}

var loginTmpl = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Bridge — Sign in</title></head>
<body>
<h1>Bridge</h1>
{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}
<form method="post" action="/ui/login">
<input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
<p><label for="username">User</label> <input id="username" type="text" name="username" value="bridge" autocomplete="username" readonly></p>
<p><label for="passphrase">Passphrase</label> <input id="passphrase" type="password" name="passphrase" autocomplete="current-password" required autofocus></p>
<p><button type="submit">Sign in</button></p>
</form>
</body>
</html>
`))

var homeTmpl = template.Must(template.New("home").Parse(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Bridge — Admin</title></head>
<body>
<h1>Bridge</h1>
<p>Signed in.</p>
<form method="post" action="/ui/logout">
<input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
<p><button type="submit">Sign out</button></p>
</form>
</body>
</html>
`))

func renderHTML(w http.ResponseWriter, status int, t *template.Template, data any) {
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		front.WriteError(w, api.InternalError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// chanListener feeds handed-over connections into net/http.Server.
type chanListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newChanListener() *chanListener {
	return &chanListener{ch: make(chan net.Conn, 16), done: make(chan struct{})}
}

func (l *chanListener) push(c net.Conn) bool {
	select {
	case <-l.done:
		return false
	default:
	}
	select {
	case l.ch <- c:
		return true
	case <-l.done:
		return false
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return &net.TCPAddr{} }

// portConn carries which admin port a connection arrived on and reports its close to front.
type portConn struct {
	net.Conn
	port    front.Port
	once    sync.Once
	onClose func()
}

func (c *portConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}
