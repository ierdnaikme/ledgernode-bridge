package adminweb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/limits"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

const (
	testPass     = "correct-horse-battery-staple-99"
	testHost     = "bridge-admin.example.com"
	testOrigin   = "https://bridge-admin.example.com"
	testClientIP = "198.51.100.10"
)

// derived caches each test vault's derived passphrase credential: Argon2id at its full cost runs
// once per vault rather than at every open a test makes.
var derived sync.Map // vaultfs.Root -> vault.Credential

// openTestVault opens the vault at root with the test passphrase.
func openTestVault(t *testing.T, root vaultfs.Root) (*vault.Session, error) {
	t.Helper()
	c, ok := derived.Load(root)
	if !ok {
		cred, err := vault.PreparePassphrase(root, []byte(testPass))
		if err != nil {
			return nil, err
		}
		c, _ = derived.LoadOrStore(root, cred)
	}
	cred := c.(vault.Credential)
	cred.Secret = append([]byte(nil), cred.Secret...)
	return vault.Open(context.Background(), root, cred, time.Now())
}

// admin is a signed-in browser against one test server.
type admin struct {
	t      *testing.T
	h      http.Handler
	cookie *http.Cookie
	csrf   string
}

// signIn signs in with the passphrase and returns the browser; the CSRF token comes from the status
// page.
func signIn(t *testing.T, h http.Handler, pass string) *admin {
	t.Helper()
	formCookie, csrf, _ := getLoginForm(t, h, testHost, testClientIP)
	rec := postLogin(h, testHost, testOrigin, testClientIP, formCookie, csrf, pass)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/ui/" {
		t.Fatalf("sign in: %d %q", rec.Code, rec.Body.String())
	}
	a := &admin{t: t, h: h, cookie: findCookie(t, rec.Result().Cookies(), sessionCookieName)}
	a.csrf = extractCSRF(t, a.get("/ui/").Body.String())
	return a
}

func (a *admin) get(path string) *httptest.ResponseRecorder {
	return request(a.h, http.MethodGet, path, nil, a.cookie)
}

// post sends a form with the session's CSRF token and the right Origin.
func (a *admin) post(path string, form url.Values) *httptest.ResponseRecorder {
	if form == nil {
		form = url.Values{}
	}
	if form.Get("csrf_token") == "" {
		form.Set("csrf_token", a.csrf)
	}
	return request(a.h, http.MethodPost, path, form, a.cookie)
}

func request(h http.Handler, method, path string, form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
	var req *http.Request
	if form != nil {
		req = httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", testOrigin)
	} else {
		req = httptest.NewRequestWithContext(context.Background(), method, path, nil)
	}
	req.Host = testHost
	req.Header.Set("X-Forwarded-For", testClientIP)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func checkPageHeaders(t *testing.T, path string, rec *httptest.ResponseRecorder) {
	t.Helper()
	want := map[string]string{
		"Cache-Control":           "no-store",
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "same-origin",
		"X-Frame-Options":         "DENY",
		"Content-Security-Policy": adminCSP,
	}
	for k, v := range want {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s: %s = %q, want %q", path, k, got, v)
		}
	}
	for _, k := range []string{"Permissions-Policy", "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy"} {
		if rec.Header().Get(k) == "" {
			t.Errorf("%s: missing %s", path, k)
		}
	}
}

func TestEveryPageNeedsASession(t *testing.T) {
	clk := newFakeClock()
	root := newTestVault(t, testPass)
	srv, _, _ := newTestServer(t, root, clk, limits.New(clk.Now))
	h := srv.Handler(front.AdminPort)

	for _, sec := range sections {
		rec := request(h, http.MethodGet, sec.Path, nil, nil)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/ui/login" {
			t.Errorf("signed out GET %s: %d %q, want 303 to /ui/login", sec.Path, rec.Code, rec.Header().Get("Location"))
		}
		checkPageHeaders(t, sec.Path, rec)
	}

	// Control: signed in, every page answers inside the shell, with its section marked.
	a := signIn(t, h, testPass)
	for _, sec := range sections {
		rec := a.get(sec.Path)
		body := rec.Body.String()
		if rec.Code != http.StatusOK {
			t.Fatalf("signed in GET %s: %d %q", sec.Path, rec.Code, body)
		}
		checkPageHeaders(t, sec.Path, rec)
		if !strings.Contains(body, `<a href="`+sec.Path+`" aria-current="page">`) {
			t.Errorf("%s: its section is not marked current", sec.Path)
		}
		for _, other := range sections {
			if !strings.Contains(body, `href="`+other.Path+`"`) {
				t.Errorf("%s: navigation lacks %s", sec.Path, other.Path)
			}
		}
		if !strings.Contains(body, `action="/ui/logout"`) || !strings.Contains(body, `value="`+a.csrf+`"`) {
			t.Errorf("%s: no sign-out form with the session's CSRF token", sec.Path)
		}
		if strings.Contains(strings.ToLower(body), "<script") {
			t.Errorf("%s: a page runs no script", sec.Path)
		}
	}
}

func TestFormsNeedTheSessionsCSRFTokenAndOrigin(t *testing.T) {
	clk := newFakeClock()
	root := newTestVault(t, testPass)
	srv, _, _ := newTestServer(t, root, clk, limits.New(clk.Now))
	h := srv.Handler(front.AdminPort)
	var reached int
	srv.Register("POST /ui/test-form", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached++
		w.WriteHeader(http.StatusNoContent)
	}))

	// Signed out, a form is refused before the handler.
	if rec := request(h, http.MethodPost, "/ui/test-form", url.Values{"csrf_token": {"x"}}, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("signed out POST: %d, want 401", rec.Code)
	}
	a := signIn(t, h, testPass)
	if rec := a.post("/ui/test-form", url.Values{"csrf_token": {"not-the-token"}}); rec.Code != http.StatusForbidden {
		t.Fatalf("wrong CSRF: %d, want 403", rec.Code)
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/ui/test-form",
		strings.NewReader(url.Values{"csrf_token": {a.csrf}}.Encode()))
	req.Host = testHost
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example.net")
	req.Header.Set("X-Forwarded-For", testClientIP)
	req.AddCookie(a.cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wrong Origin: %d, want 403", rec.Code)
	}
	if reached != 0 {
		t.Fatalf("a refused form reached its handler %d times", reached)
	}
	// Control: the right token and Origin reach it.
	if rec := a.post("/ui/test-form", nil); rec.Code != http.StatusNoContent || reached != 1 {
		t.Fatalf("right CSRF and Origin: %d, reached %d", rec.Code, reached)
	}
}

func TestStyleSheetIsServedWithoutASession(t *testing.T) {
	clk := newFakeClock()
	root := newTestVault(t, testPass)
	srv, _, _ := newTestServer(t, root, clk, limits.New(clk.Now))
	h := srv.Handler(front.AdminPort)
	rec := request(h, http.MethodGet, styleSheetPath, nil, nil)
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/css") || rec.Body.Len() != len(styleCSS) {
		t.Fatalf("style sheet: %d %q %d bytes", rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
	}
	checkPageHeaders(t, styleSheetPath, rec)
	if strings.Contains(string(styleCSS), "url(") || strings.Contains(string(styleCSS), "@import") {
		t.Fatal("the style sheet loads nothing else: the CSP allows only itself")
	}
	// The sign-in page uses it too.
	_, _, login := getLoginForm(t, h, testHost, testClientIP)
	if !strings.Contains(login.Body.String(), `href="`+styleSheetPath+`"`) {
		t.Fatal("the sign-in page doesn't link the style sheet")
	}
}

// The terminal hints name the installation's own container, so a second installation on the host
// never sends its owner to the first one's.
func TestHintsNameTheContainer(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{"": "bridge", "bridge-two": "bridge-two"} {
		s := &Server{settings: front.Settings{Name: name}}
		for tmpl, command := range map[string]string{"pair-help": "pair", "gc-add": "gocardless"} {
			w := httptest.NewRecorder()
			s.renderPage(w, http.StatusOK, tmpl, pageData{})
			if hint := "docker exec -it " + want + " lnbridge " + command; !strings.Contains(w.Body.String(), hint) {
				t.Errorf("%s with name %q: no %q in %q", tmpl, name, hint, w.Body.String())
			}
		}
	}
}
