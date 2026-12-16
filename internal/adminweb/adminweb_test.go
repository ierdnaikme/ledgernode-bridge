package adminweb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/limits"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type fakeAsker struct {
	lim         *limits.Limits
	mu          sync.Mutex
	adminClosed int
}

func (a *fakeAsker) Ask(_ context.Context, m link.Message) (link.Message, error) {
	return a.lim.OnVaultRequest(m), nil
}

func (a *fakeAsker) Notify(kind string, body []byte) error {
	a.lim.OnVaultMessage(link.Message{Kind: kind, Body: body})
	if kind == limits.KindAdminClosed {
		a.mu.Lock()
		a.adminClosed++
		a.mu.Unlock()
	}
	return nil
}

func testSettings() front.Settings {
	return front.Settings{
		Profile:       front.Caddy,
		PhoneHost:     "bridge.example.com",
		AdminHost:     "bridge-admin.example.com",
		AdminLoopback: true,
	}
}

func newTestVault(t *testing.T, passphrase string) vaultfs.Root {
	t.Helper()
	t.Setenv("LNB_TEST_ARGON2_KIB", "8192")
	root := vaultfs.Root{Data: t.TempDir(), Identity: t.TempDir()}
	if _, err := vault.Setup(context.Background(), root, []byte(passphrase), time.Now()); err != nil {
		t.Fatalf("vault.Setup: %v", err)
	}
	return root
}

func newTestServer(t *testing.T, root vaultfs.Root, clk *fakeClock, lim *limits.Limits) (*Server, *vaultproc.Life, *fakeAsker) {
	t.Helper()
	return newTestServerWith(t, root, clk, lim, Config{})
}

// newTestServerWith is newTestServer with more of the configuration; Root, Settings, Life, Asker and
// Now are filled in.
func newTestServerWith(t *testing.T, root vaultfs.Root, clk *fakeClock, lim *limits.Limits, cfg Config) (*Server, *vaultproc.Life, *fakeAsker) {
	t.Helper()
	life := vaultproc.NewLife(vaultproc.DefaultLimits(), clk.Now)
	asker := &fakeAsker{lim: lim}
	cfg.Root, cfg.Settings, cfg.Life, cfg.Asker, cfg.Now = root, testSettings(), life, asker, clk.Now
	if cfg.ControlDir == "" {
		cfg.ControlDir = t.TempDir() // no status socket: front reads as not running
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("adminweb.New: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return srv, life, asker
}

var csrfInputRE = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

func extractCSRF(t *testing.T, body string) string {
	t.Helper()
	m := csrfInputRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no csrf_token input in body: %q", body)
	}
	return m[1]
}

func findCookie(t *testing.T, cookies []*http.Cookie, name string) *http.Cookie {
	t.Helper()
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("cookie %q not found in %v", name, cookies)
	return nil
}

func getLoginForm(t *testing.T, h http.Handler, host, clientIP string) (*http.Cookie, string, *httptest.ResponseRecorder) {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/ui/login", nil)
	req.Host = host
	if clientIP != "" {
		req.Header.Set("X-Forwarded-For", clientIP)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /ui/login: status %d, body %q", rec.Code, rec.Body.String())
	}
	c := findCookie(t, rec.Result().Cookies(), formCSRFCookieName)
	return c, extractCSRF(t, rec.Body.String()), rec
}

func postLogin(h http.Handler, host, origin, clientIP string, formCookie *http.Cookie, csrf, pass string) *httptest.ResponseRecorder {
	form := url.Values{"csrf_token": {csrf}, "passphrase": {pass}}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/ui/login", strings.NewReader(form.Encode()))
	req.Host = host
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if clientIP != "" {
		req.Header.Set("X-Forwarded-For", clientIP)
	}
	if formCookie != nil {
		req.AddCookie(formCookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestSignInFormAndHeaders(t *testing.T) {
	const pass = "correct-horse-battery-staple-99"
	clk := newFakeClock()
	lim := limits.New(clk.Now)
	root := newTestVault(t, pass)
	srv, _, _ := newTestServer(t, root, clk, lim)
	h := srv.Handler(front.AdminPort)

	c, _, rec := getLoginForm(t, h, "bridge-admin.example.com", "198.51.100.10")
	body := rec.Body.String()

	if strings.Contains(strings.ToLower(body), "<script") {
		t.Fatalf("sign-in form must have no scripts: %q", body)
	}
	if !strings.Contains(body, `autocomplete="current-password"`) {
		t.Fatalf("sign-in form missing autocomplete=current-password: %q", body)
	}
	if !strings.Contains(body, `value="bridge"`) || !strings.Contains(body, `autocomplete="username"`) {
		t.Fatalf("sign-in form missing fixed username: %q", body)
	}
	for _, hdr := range []string{
		"Cache-Control", "X-Content-Type-Options", "Referrer-Policy",
		"Content-Security-Policy", "Permissions-Policy", "X-Frame-Options",
		"Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy",
	} {
		if rec.Header().Get(hdr) == "" {
			t.Errorf("missing security header %s", hdr)
		}
	}
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || !strings.HasPrefix(c.Name, "__Host-") {
		t.Fatalf("bad form CSRF cookie attributes: %+v", c)
	}
}

func TestSignInSessionSignOutAndExpiry(t *testing.T) {
	const pass = "correct-horse-battery-staple-99"
	clk := newFakeClock()
	lim := limits.New(clk.Now)
	root := newTestVault(t, pass)
	srv, life, _ := newTestServer(t, root, clk, lim)
	h := srv.Handler(front.AdminPort)

	// Unauthenticated GET /ui/ redirects to /ui/login.
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/ui/", nil)
	req.Host = "bridge-admin.example.com"
	req.Header.Set("X-Forwarded-For", "198.51.100.10")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/ui/login" {
		t.Fatalf("GET /ui/ unauthenticated: %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// Sign in.
	formCookie, csrf, _ := getLoginForm(t, h, "bridge-admin.example.com", "198.51.100.10")
	rec = postLogin(h, "bridge-admin.example.com", "https://bridge-admin.example.com", "198.51.100.10", formCookie, csrf, pass)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/ui/" {
		t.Fatalf("POST /ui/login: %d body=%q", rec.Code, rec.Body.String())
	}
	sessCookie := findCookie(t, rec.Result().Cookies(), sessionCookieName)
	if !sessCookie.Secure || !sessCookie.HttpOnly || sessCookie.SameSite != http.SameSiteStrictMode || sessCookie.Path != "/" || !strings.HasPrefix(sessCookie.Name, "__Host-") {
		t.Fatalf("bad session cookie attributes: %+v", sessCookie)
	}

	// Authenticated GET /ui/ shows the signed-in page and a logout CSRF token.
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/ui/", nil)
	req.Host = "bridge-admin.example.com"
	req.Header.Set("X-Forwarded-For", "198.51.100.10")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<h1>Status</h1>") {
		t.Fatalf("GET /ui/ signed in: %d %q", rec.Code, rec.Body.String())
	}
	logoutCSRF := extractCSRF(t, rec.Body.String())

	// A page registered later receives SessionFrom(ctx).
	var gotSess *Session
	srv.Register("GET /ui/test-page", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSess = SessionFrom(r.Context())
		w.WriteHeader(http.StatusOK)
	}))
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/ui/test-page", nil)
	req.Host = "bridge-admin.example.com"
	req.Header.Set("X-Forwarded-For", "198.51.100.10")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || gotSess == nil || gotSess.Work == nil {
		t.Fatalf("registered page: code=%d sess=%v", rec.Code, gotSess)
	}

	// Touch keeps session alive past 14 minutes, but 15 idle minutes expire it.
	clk.Advance(10 * time.Minute)
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/ui/", nil)
	req.Host = "bridge-admin.example.com"
	req.Header.Set("X-Forwarded-For", "198.51.100.10")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("after 10m: %d", rec.Code)
	}

	// Logout with wrong CSRF is refused; with right CSRF signs out and retires the process.
	form := url.Values{"csrf_token": {"wrong-csrf"}}
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/ui/logout", strings.NewReader(form.Encode()))
	req.Host = "bridge-admin.example.com"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://bridge-admin.example.com")
	req.Header.Set("X-Forwarded-For", "198.51.100.10")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("logout with wrong CSRF: %d, want 403", rec.Code)
	}

	form = url.Values{"csrf_token": {logoutCSRF}}
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/ui/logout", strings.NewReader(form.Encode()))
	req.Host = "bridge-admin.example.com"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://bridge-admin.example.com")
	req.Header.Set("X-Forwarded-For", "198.51.100.10")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/ui/login" {
		t.Fatalf("logout: %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	if !life.Retired() {
		t.Fatal("vault process should retire after last admin session signs out")
	}
}

func TestSessionIdleAndHardLimits(t *testing.T) {
	const pass = "correct-horse-battery-staple-99"
	root := newTestVault(t, pass)

	t.Run("idle 15m", func(t *testing.T) {
		clk := newFakeClock()
		lim := limits.New(clk.Now)
		srv, life, _ := newTestServer(t, root, clk, lim)
		h := srv.Handler(front.AdminPort)

		formCookie, csrf, _ := getLoginForm(t, h, "bridge-admin.example.com", "198.51.100.10")
		rec := postLogin(h, "bridge-admin.example.com", "https://bridge-admin.example.com", "198.51.100.10", formCookie, csrf, pass)
		sessCookie := findCookie(t, rec.Result().Cookies(), sessionCookieName)

		clk.Advance(15*time.Minute + time.Second)
		life.Check()

		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/ui/", nil)
		req.Host = "bridge-admin.example.com"
		req.Header.Set("X-Forwarded-For", "198.51.100.10")
		req.AddCookie(sessCookie)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusOK {
			t.Fatal("session should have expired after 15 idle minutes")
		}
		if !life.Retired() {
			t.Fatal("process should retire after idle session expires")
		}
	})

	t.Run("hard 60m", func(t *testing.T) {
		clk := newFakeClock()
		lim := limits.New(clk.Now)
		srv, life, _ := newTestServer(t, root, clk, lim)
		h := srv.Handler(front.AdminPort)

		formCookie, csrf, _ := getLoginForm(t, h, "bridge-admin.example.com", "198.51.100.10")
		rec := postLogin(h, "bridge-admin.example.com", "https://bridge-admin.example.com", "198.51.100.10", formCookie, csrf, pass)
		sessCookie := findCookie(t, rec.Result().Cookies(), sessionCookieName)

		// Touch every 10 minutes up to 50 minutes: still alive.
		for range 5 {
			clk.Advance(10 * time.Minute)
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/ui/", nil)
			req.Host = "bridge-admin.example.com"
			req.Header.Set("X-Forwarded-For", "198.51.100.10")
			req.AddCookie(sessCookie)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200 during active session, got %d", rec.Code)
			}
		}
		// Past 60 minutes total: hard limit ends it despite recent activity.
		clk.Advance(10*time.Minute + time.Second)
		life.Check()
		if !life.Retired() {
			t.Fatal("process should retire after 60-minute hard limit")
		}
	})
}

func TestSignInRateLimitAndOtherClient(t *testing.T) {
	const pass = "correct-horse-battery-staple-99"
	clk := newFakeClock()
	lim := limits.New(clk.Now)
	root := newTestVault(t, pass)

	// Five failed attempts from client A (each retires its vault process, so a fresh server models
	// the next vault process, sharing front's limits).
	for i := range 5 {
		srv, life, _ := newTestServer(t, root, clk, lim)
		h := srv.Handler(front.AdminPort)
		formCookie, csrf, _ := getLoginForm(t, h, "bridge-admin.example.com", "198.51.100.1")
		rec := postLogin(h, "bridge-admin.example.com", "https://bridge-admin.example.com", "198.51.100.1", formCookie, csrf, "wrong-passphrase")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got %d, want 401", i+1, rec.Code)
		}
		if !life.Retired() {
			t.Fatalf("attempt %d: vault process did not retire after failed Argon2id", i+1)
		}
	}

	// Sixth attempt from client A is slowed with 429 + Retry-After, while client B signs in.
	srv, _, _ := newTestServer(t, root, clk, lim)
	h := srv.Handler(front.AdminPort)

	formCookieA, csrfA, _ := getLoginForm(t, h, "bridge-admin.example.com", "198.51.100.1")
	recA := postLogin(h, "bridge-admin.example.com", "https://bridge-admin.example.com", "198.51.100.1", formCookieA, csrfA, pass)
	if recA.Code != http.StatusTooManyRequests {
		t.Fatalf("6th attempt from client A: got %d, want 429", recA.Code)
	}
	if ra, err := strconv.Atoi(recA.Header().Get("Retry-After")); err != nil || ra < 1 {
		t.Fatalf("bad Retry-After %q", recA.Header().Get("Retry-After"))
	}

	// Client B signs in without trouble.
	formCookieB, csrfB, _ := getLoginForm(t, h, "bridge-admin.example.com", "198.51.100.2")
	recB := postLogin(h, "bridge-admin.example.com", "https://bridge-admin.example.com", "198.51.100.2", formCookieB, csrfB, pass)
	if recB.Code != http.StatusSeeOther || recB.Header().Get("Location") != "/ui/" {
		t.Fatalf("client B sign-in: got %d, want 303", recB.Code)
	}

	// Never a lockout: after the minute window passes, client A can sign in.
	clk.Advance(time.Minute + time.Second)
	srv2, _, _ := newTestServer(t, root, clk, lim)
	h2 := srv2.Handler(front.AdminPort)
	formCookieA2, csrfA2, _ := getLoginForm(t, h2, "bridge-admin.example.com", "198.51.100.1")
	recA2 := postLogin(h2, "bridge-admin.example.com", "https://bridge-admin.example.com", "198.51.100.1", formCookieA2, csrfA2, pass)
	if recA2.Code != http.StatusSeeOther || recA2.Header().Get("Location") != "/ui/" {
		t.Fatalf("client A after window: got %d, want 303", recA2.Code)
	}
}

func TestOriginHostAndLoopbackRules(t *testing.T) {
	const pass = "correct-horse-battery-staple-99"
	clk := newFakeClock()
	lim := limits.New(clk.Now)
	root := newTestVault(t, pass)

	t.Run("origin refused without or wrong origin, control passes", func(t *testing.T) {
		srv, _, _ := newTestServer(t, root, clk, lim)
		h := srv.Handler(front.AdminPort)
		formCookie, csrf, _ := getLoginForm(t, h, "bridge-admin.example.com", "198.51.100.10")

		for _, badOrigin := range []string{"", "http://bridge-admin.example.com", "https://evil.example.com"} {
			rec := postLogin(h, "bridge-admin.example.com", badOrigin, "198.51.100.10", formCookie, csrf, pass)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("origin %q: got %d, want 403", badOrigin, rec.Code)
			}
		}
		// Positive control: exact origin passes.
		rec := postLogin(h, "bridge-admin.example.com", "https://bridge-admin.example.com", "198.51.100.10", formCookie, csrf, pass)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("control origin: got %d, want 303", rec.Code)
		}
	})

	t.Run("wrong host refused, control passes", func(t *testing.T) {
		srv, _, _ := newTestServer(t, root, clk, lim)
		h := srv.Handler(front.AdminPort)
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/ui/login", nil)
		req.Host = "other.example.com"
		req.Header.Set("X-Forwarded-For", "198.51.100.10")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("wrong host: got %d, want 403", rec.Code)
		}
		// Positive control.
		req.Host = "bridge-admin.example.com"
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("right host: got %d, want 200", rec.Code)
		}
	})

	t.Run("loopback 8789 needs no client header and checks matching origin", func(t *testing.T) {
		srv, _, _ := newTestServer(t, root, clk, lim)
		h := srv.Handler(front.AdminLoopbackPort)
		formCookie, csrf, _ := getLoginForm(t, h, "localhost:8788", "")

		// Mismatched loopback origin refused.
		rec := postLogin(h, "localhost:8788", "http://127.0.0.1:8788", "", formCookie, csrf, pass)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("mismatched loopback origin: got %d, want 403", rec.Code)
		}
		// Matching loopback origin passes.
		rec = postLogin(h, "localhost:8788", "http://localhost:8788", "", formCookie, csrf, pass)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("matching loopback origin: got %d, want 303", rec.Code)
		}
	})

	t.Run("body cap 64 KiB", func(t *testing.T) {
		srv, _, _ := newTestServer(t, root, clk, lim)
		h := srv.Handler(front.AdminPort)
		big := strings.Repeat("a", maxBodyBytes+1)
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/ui/login", strings.NewReader(big))
		req.Host = "bridge-admin.example.com"
		req.Header.Set("Origin", "https://bridge-admin.example.com")
		req.Header.Set("X-Forwarded-For", "198.51.100.10")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized body: got %d, want 413", rec.Code)
		}
	})
}
