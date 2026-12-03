//go:build fakebank

package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var adminCSRFRE = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

type adminResp struct {
	status  int
	header  http.Header
	cookies []*http.Cookie
	body    string
}

func adminDo(t *testing.T, addr, method, path, host, origin, clientIP string, cookies []*http.Cookie, form url.Values) adminResp {
	t.Helper()
	conn, err := new(net.Dialer).DialContext(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	var body string
	if form != nil {
		body = form.Encode()
	}
	var req strings.Builder
	fmt.Fprintf(&req, "%s %s HTTP/1.1\r\n", method, path)
	fmt.Fprintf(&req, "Host: %s\r\n", host)
	req.WriteString("Connection: close\r\n")
	if clientIP != "" {
		fmt.Fprintf(&req, "X-Forwarded-For: %s\r\n", clientIP)
	}
	if origin != "" {
		fmt.Fprintf(&req, "Origin: %s\r\n", origin)
	}
	if len(cookies) > 0 {
		parts := make([]string, len(cookies))
		for i, c := range cookies {
			parts[i] = c.Name + "=" + c.Value
		}
		fmt.Fprintf(&req, "Cookie: %s\r\n", strings.Join(parts, "; "))
	}
	if form != nil {
		req.WriteString("Content-Type: application/x-www-form-urlencoded\r\n")
		fmt.Fprintf(&req, "Content-Length: %d\r\n", len(body))
	}
	req.WriteString("\r\n")
	req.WriteString(body)

	if _, err := io.WriteString(conn, req.String()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return adminResp{status: resp.StatusCode, header: resp.Header, cookies: resp.Cookies(), body: string(b)}
}

func cookieByName(t *testing.T, cookies []*http.Cookie, name string) *http.Cookie {
	t.Helper()
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("cookie %q not found in %v", name, cookies)
	return nil
}

func extractAdminCSRF(t *testing.T, body string) string {
	t.Helper()
	m := adminCSRFRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no csrf_token in %q", body)
	}
	return m[1]
}

// End-to-end admin sign-in through serve and the vault process: six wrong passphrases from one
// address slow it while another signs in, a POST without the right Origin is refused (control:
// with it, passes), loopback 8789 works without a client address header, and sign-out exits the
// vault process.
func TestServeAdminSignIn(t *testing.T) {
	t.Parallel()
	env, log := startServe(t, lightArgon2Env, "LNB_ADMIN_LOOPBACK=1")
	admin := portAddr(t, log, "8788")
	loopback := portAddr(t, log, "8789")

	pass := setupThroughTerminal(t, env)
	log.waitFor(t, "the vault process ended", 1)

	const host = "bridge-admin.example.com"
	const origin = "https://bridge-admin.example.com"

	// Five wrong passphrases from client A (each retires its vault process; front keeps the count).
	for i := range 5 {
		resp := adminDo(t, admin, "GET", "/ui/login", host, "", "198.51.100.1", nil, nil)
		if resp.status != 200 {
			t.Fatalf("attempt %d GET /ui/login: %d", i+1, resp.status)
		}
		formCookie := cookieByName(t, resp.cookies, "__Host-lnbridge_form_csrf")
		csrf := extractAdminCSRF(t, resp.body)

		resp = adminDo(t, admin, "POST", "/ui/login", host, origin, "198.51.100.1",
			[]*http.Cookie{formCookie}, url.Values{"csrf_token": {csrf}, "passphrase": {"wrong-passphrase"}})
		if resp.status != 401 {
			t.Fatalf("attempt %d POST /ui/login: %d, want 401", i+1, resp.status)
		}
		log.waitFor(t, "the vault process ended", 2+i)
	}

	// Sixth attempt from client A is slowed (429 + Retry-After).
	resp := adminDo(t, admin, "GET", "/ui/login", host, "", "198.51.100.1", nil, nil)
	if resp.status != 200 {
		t.Fatalf("6th GET /ui/login: %d", resp.status)
	}
	formCookieA := cookieByName(t, resp.cookies, "__Host-lnbridge_form_csrf")
	csrfA := extractAdminCSRF(t, resp.body)
	resp = adminDo(t, admin, "POST", "/ui/login", host, origin, "198.51.100.1",
		[]*http.Cookie{formCookieA}, url.Values{"csrf_token": {csrfA}, "passphrase": {pass}})
	if resp.status != 429 {
		t.Fatalf("6th attempt from client A: %d, want 429", resp.status)
	}
	if ra, err := strconv.Atoi(resp.header.Get("Retry-After")); err != nil || ra < 1 {
		t.Fatalf("bad Retry-After: %q", resp.header.Get("Retry-After"))
	}

	// Client B: POST without the right Origin is refused; with the right Origin it signs in.
	resp = adminDo(t, admin, "GET", "/ui/login", host, "", "198.51.100.2", nil, nil)
	if resp.status != 200 {
		t.Fatalf("client B GET /ui/login: %d", resp.status)
	}
	formCookieB := cookieByName(t, resp.cookies, "__Host-lnbridge_form_csrf")
	csrfB := extractAdminCSRF(t, resp.body)

	resp = adminDo(t, admin, "POST", "/ui/login", host, "https://wrong.example.com", "198.51.100.2",
		[]*http.Cookie{formCookieB}, url.Values{"csrf_token": {csrfB}, "passphrase": {pass}})
	if resp.status != 403 {
		t.Fatalf("POST with wrong Origin: %d, want 403", resp.status)
	}

	resp = adminDo(t, admin, "POST", "/ui/login", host, origin, "198.51.100.2",
		[]*http.Cookie{formCookieB}, url.Values{"csrf_token": {csrfB}, "passphrase": {pass}})
	if resp.status != 303 || resp.header.Get("Location") != "/ui/" {
		t.Fatalf("client B sign-in: %d loc=%q", resp.status, resp.header.Get("Location"))
	}
	sessCookie := cookieByName(t, resp.cookies, "__Host-lnbridge_session")

	// Signed-in page renders, and loopback 8789 also accepts the session without X-Forwarded-For.
	resp = adminDo(t, loopback, "GET", "/ui/", "localhost:8788", "", "", []*http.Cookie{sessCookie}, nil)
	if resp.status != 200 || !strings.Contains(resp.body, `action="/ui/logout"`) {
		t.Fatalf("GET /ui/ on 8789: %d %q", resp.status, resp.body)
	}
	logoutCSRF := extractAdminCSRF(t, resp.body)

	// Sign out ends the session and the vault process exits.
	resp = adminDo(t, loopback, "POST", "/ui/logout", "localhost:8788", "http://localhost:8788", "",
		[]*http.Cookie{sessCookie}, url.Values{"csrf_token": {logoutCSRF}})
	if resp.status != 303 || resp.header.Get("Location") != "/ui/login" {
		t.Fatalf("POST /ui/logout: %d loc=%q", resp.status, resp.header.Get("Location"))
	}
	log.waitFor(t, "the vault process ended", 7)
}
