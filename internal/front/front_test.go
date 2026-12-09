package front

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func settings(t *testing.T, profile Profile) Settings {
	t.Helper()
	admin := "bridge-admin.example.com"
	if profile == Tailscale {
		admin = "bridge.example.ts.net:8443"
	}
	phone := "bridge.example.com"
	if profile == Tailscale {
		phone = "bridge.example.ts.net"
	}
	s, err := SettingsFrom(env(map[string]string{EnvProfile: string(profile), EnvPhoneHost: phone, EnvAdminHost: admin}))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAccessConfirmed(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		profile, value string
		warn           bool
	}{
		{"cloudflare", "", true},
		{"cloudflare", "0", true},
		{"cloudflare", "1", false},
		{"caddy", "", false},
		{"caddy", "1", false},
	} {
		s, err := SettingsFrom(env(map[string]string{EnvProfile: c.profile, EnvPhoneHost: "bridge.example.com",
			EnvAdminHost: "bridge-admin.example.com", EnvAccess: c.value}))
		if err != nil || s.AccessUnconfirmed() != c.warn {
			t.Errorf("%s with %q: warns %v, want %v (%v)", c.profile, c.value, s.AccessUnconfirmed(), c.warn, err)
		}
	}
}

func TestGoCardlessSandbox(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		profile, value string
		on             bool
	}{
		{"caddy", "", false},
		{"caddy", "0", false},
		{"caddy", "1", true},
		{"cloudflare", "1", true},
	} {
		s, err := SettingsFrom(env(map[string]string{EnvProfile: c.profile, EnvPhoneHost: "bridge.example.com",
			EnvAdminHost: "bridge-admin.example.com", EnvGCSandbox: c.value}))
		if err != nil || s.GoCardlessSandbox != c.on {
			t.Errorf("%s with %q: on %v, want %v (%v)", c.profile, c.value, s.GoCardlessSandbox, c.on, err)
		}
	}
}

func TestSettings(t *testing.T) {
	t.Parallel()
	good := map[string]string{EnvProfile: "cloudflare", EnvPhoneHost: "bridge.example.com", EnvAdminHost: "bridge-admin.example.com", EnvAdminLoopback: "1"}
	s, err := SettingsFrom(env(good))
	if err != nil || !s.AdminLoopback || s.Profile != Cloudflare {
		t.Fatalf("valid settings: %+v, %v", s, err)
	}
	ts := map[string]string{EnvProfile: "tailscale", EnvPhoneHost: "bridge.example.ts.net", EnvAdminHost: "bridge.example.ts.net:8443"}
	if _, err := SettingsFrom(env(ts)); err != nil {
		t.Fatalf("tailscale: %v", err)
	}
	with := func(base map[string]string, k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range base {
			m[a] = b
		}
		m[k] = v
		return m
	}
	for name, m := range map[string]map[string]string{
		"no profile":           with(good, EnvProfile, ""),
		"unknown profile":      with(good, EnvProfile, "nginx"),
		"phone host with port": with(good, EnvPhoneHost, "bridge.example.com:443"),
		"phone host uppercase": with(good, EnvPhoneHost, "Bridge.example.com"),
		"phone host no dot":    with(good, EnvPhoneHost, "bridge"),
		"phone host trailing":  with(good, EnvPhoneHost, "bridge.example.com."),
		"phone host scheme":    with(good, EnvPhoneHost, "https://bridge.example.com"),
		"phone host empty":     with(good, EnvPhoneHost, ""),
		"admin host port":      with(good, EnvAdminHost, "bridge-admin.example.com:8443"),
		"admin host empty":     with(good, EnvAdminHost, ""),
		"loopback yes":         with(good, EnvAdminLoopback, "yes"),
		"tailscale no port":    with(ts, EnvAdminHost, "bridge.example.ts.net"),
		"tailscale other port": with(ts, EnvAdminHost, "bridge.example.ts.net:443"),
		"tailscale loopback":   with(ts, EnvAdminLoopback, "1"),
		"access yes":           with(good, EnvAccess, "yes"),
		"gc sandbox yes":       with(good, EnvGCSandbox, "yes"),
		"gc sandbox true":      with(good, EnvGCSandbox, "true"),
		"name uppercase":       with(good, EnvName, "Bridge-two"),
		"name leading hyphen":  with(good, EnvName, "-bridge"),
		"name trailing hyphen": with(good, EnvName, "bridge-"),
		"name with a dot":      with(good, EnvName, "bridge.two"),
		"name underscore":      with(good, EnvName, "bridge_two"),
		"name with a space":    with(good, EnvName, "bridge two"),
		"name too long":        with(good, EnvName, strings.Repeat("b", 64)),
	} {
		if _, err := SettingsFrom(env(m)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// LNB_NAME names the core's container in every hint; unset, it is bridge.
func TestName(t *testing.T) {
	t.Parallel()
	base := map[string]string{EnvProfile: "caddy", EnvPhoneHost: "bridge.example.com", EnvAdminHost: "bridge-admin.example.com"}
	s, err := SettingsFrom(env(base))
	if err != nil || s.Name != "bridge" || s.Container() != "bridge" {
		t.Fatalf("unset: %q, %q, %v", s.Name, s.Container(), err)
	}
	if (Settings{}).Container() != "bridge" {
		t.Fatal("settings never read must name the default container")
	}
	base[EnvName] = "bridge-two"
	s, err = SettingsFrom(env(base))
	if err != nil || s.Container() != "bridge-two" {
		t.Fatalf("set: %q, %v", s.Container(), err)
	}
	for value, want := range map[string]string{"": "bridge", "bridge-two": "bridge-two", "Bad Name": "bridge", strings.Repeat("b", 63): strings.Repeat("b", 63)} {
		if got := NameFrom(env(map[string]string{EnvName: value})); got != want {
			t.Errorf("NameFrom(%q) = %q, want %q", value, got, want)
		}
	}
	if body := setupBody("bridge-two"); !strings.Contains(body, "<code>docker exec -it bridge-two lnbridge setup</code>") {
		t.Errorf("the setup page names another container: %q", body)
	}
}

func serve(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func request(method, host, path string, body io.Reader, headers ...string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), method, "http://placeholder"+path, body)
	r.Host = host
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	return r
}

func expectError(t *testing.T, w *httptest.ResponseRecorder, code api.Code) {
	t.Helper()
	if w.Code != code.Status() || w.Body.String() != string(code.Body()) || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("want %s, got %d %q", code, w.Code, w.Body.String())
	}
}

var everyAnswerHeaders = []string{"Cache-Control", "X-Content-Type-Options", "Referrer-Policy", "Content-Security-Policy",
	"Permissions-Policy", "X-Frame-Options", "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy"}

func echoRoutes() []Route {
	rs := Routes()
	for i := range rs {
		// These tests are about the rules before authentication; auth_test.go covers it.
		rs[i].Auth = AuthNone
		if rs[i].Handler == nil {
			rs[i].Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					_, _ = fmt.Fprintf(w, "read %d", len(Body(r))) //nolint:gosec // a test handler; no browser reads it
					return
				}
				_, _ = fmt.Fprintf(w, "route %s %s %s", r.PathValue("job_id"), r.PathValue("export_id"), Client(r)) //nolint:gosec // a test handler; no browser reads it
			})
		}
	}
	return rs
}

const xff = "X-Forwarded-For"

func TestHostPerPort(t *testing.T) {
	t.Parallel()
	s := settings(t, Caddy)
	h := PhoneHandler(s, echoRoutes(), nil, nil)
	// Control: the exact name passes.
	if w := serve(h, request("GET", "bridge.example.com", "/v1/outbox", nil, xff, "192.0.2.1")); w.Code != 200 {
		t.Fatalf("the phone host: %d %q", w.Code, w.Body.String())
	}
	for _, host := range []string{"bridge.example.com:443", "bridge.example.com:8787", "BRIDGE.example.com",
		"bridge-admin.example.com", "localhost", "127.0.0.1", "evil.example.com", ""} {
		expectError(t, serve(h, request("GET", host, "/v1/outbox", nil, xff, "192.0.2.1")), api.ForbiddenHost)
	}
	// localhost only for the health check.
	if w := serve(h, request("GET", "localhost", "/healthz", nil, xff, "192.0.2.1")); w.Code != 200 || w.Body.String() != `{"status":"ok"}` {
		t.Fatalf("localhost health: %d %q", w.Code, w.Body.String())
	}
	expectError(t, serve(h, request("GET", "localhost:8787", "/healthz", nil, xff, "192.0.2.1")), api.ForbiddenHost)
	expectError(t, serve(h, request("POST", "localhost", "/healthz", nil, xff, "192.0.2.1")), api.ForbiddenHost)

	if !HostAllowed(s, AdminPort, "bridge-admin.example.com", "GET", "/ui/") ||
		HostAllowed(s, AdminPort, "bridge-admin.example.com:8788", "GET", "/ui/") ||
		HostAllowed(s, AdminPort, "bridge.example.com", "GET", "/ui/") {
		t.Fatal("8788 host rule")
	}
	if !HostAllowed(s, AdminLoopbackPort, "localhost:8788", "GET", "/ui/") || !HostAllowed(s, AdminLoopbackPort, "127.0.0.1:8788", "GET", "/ui/") ||
		HostAllowed(s, AdminLoopbackPort, "localhost:8789", "GET", "/ui/") || HostAllowed(s, AdminLoopbackPort, "localhost", "GET", "/ui/") ||
		HostAllowed(s, AdminLoopbackPort, "bridge-admin.example.com", "GET", "/ui/") {
		t.Fatal("8789 host rule")
	}
	ts := settings(t, Tailscale)
	if !HostAllowed(ts, AdminPort, "bridge.example.ts.net:8443", "GET", "/ui/") || HostAllowed(ts, AdminPort, "bridge.example.ts.net", "GET", "/ui/") {
		t.Fatal("tailscale admin host rule")
	}
	for _, c := range []struct {
		port Port
		host string
		want string
	}{{AdminPort, "bridge-admin.example.com", "https://bridge-admin.example.com"},
		{AdminLoopbackPort, "localhost:8788", "http://localhost:8788"},
		{AdminLoopbackPort, "127.0.0.1:8788", "http://127.0.0.1:8788"}} {
		if o, ok := AdminOrigin(s, c.port, c.host); !ok || o != c.want {
			t.Fatalf("origin for %s: %q", c.host, o)
		}
	}
	if _, ok := AdminOrigin(s, AdminPort, "localhost:8788"); ok {
		t.Fatal("a loopback name on 8788 has an origin")
	}
}

// Each profile reads exactly its own header; headers a client may send for another ingress are
// ignored.
func TestClientAddressPerProfile(t *testing.T) {
	t.Parallel()
	spoof := map[string]string{"X-Real-IP": "203.0.113.66", "True-Client-IP": "203.0.113.67", "Forwarded": "for=203.0.113.68"}
	for _, p := range []Profile{Caddy, Cloudflare, Tailscale} {
		s := settings(t, p)
		own := p.AddressHeader()
		other := "CF-Connecting-IP"
		if p == Cloudflare {
			other = xff
		}
		h := http.Header{}
		h.Set(own, "192.0.2.10")
		for k, v := range spoof {
			h.Set(k, v)
		}
		h.Set(other, "203.0.113.69")
		for _, port := range []Port{PhonePort, AdminPort} {
			key, err := ClientKey(s, port, h)
			if err != nil || key != "v4:192.0.2.10" {
				t.Fatalf("%s port %d: %q, %v", p, port, key, err)
			}
		}
		// Without its own header, the others are never used.
		h.Del(own)
		if key, err := ClientKey(s, PhonePort, h); !errors.Is(err, ErrNoAddress) {
			t.Fatalf("%s without %s: %q, %v", p, own, key, err)
		}
		// On 8789 no header is read.
		h.Set(own, "192.0.2.10")
		if key, _ := ClientKey(s, AdminLoopbackPort, h); key != LoopbackClient {
			t.Fatalf("%s 8789: %q", p, key)
		}
	}
	s := settings(t, Caddy)
	for value, want := range map[string]string{
		"2001:db8:1:2:3:4:5:6":  "v6:2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::1":  "v6:2001:db8:1:2::/64",
		"::ffff:192.0.2.7":      "v4:192.0.2.7",
		" 192.0.2.8 ":           "v4:192.0.2.8",
		"2001:db8:1:3::1":       "v6:2001:db8:1:3::/64",
		"192.0.2.9, 192.0.2.10": "",
		"192.0.2.9:443":         "",
		"fe80::1%eth0":          "",
		"unknown":               "",
		"":                      "",
	} {
		h := http.Header{xff: {value}}
		key, err := ClientKey(s, PhonePort, h)
		if want == "" {
			if err == nil {
				t.Errorf("%q: accepted as %q", value, key)
			}
			continue
		}
		if err != nil || key != want {
			t.Errorf("%q: %q, %v", value, key, err)
		}
	}
	if _, err := ClientKey(s, PhonePort, http.Header{xff: {"192.0.2.1", "192.0.2.2"}}); err == nil {
		t.Error("two headers accepted")
	}
}

func TestPhoneRoutesAndErrors(t *testing.T) {
	t.Parallel()
	s := settings(t, Cloudflare)
	h := PhoneHandler(s, echoRoutes(), nil, nil)
	get := func(path string, headers ...string) *httptest.ResponseRecorder {
		return serve(h, request("GET", "bridge.example.com", path, nil, append([]string{"CF-Connecting-IP", "192.0.2.1"}, headers...)...))
	}
	if w := get("/v1/sync/challenge"); w.Code != 200 || w.Body.String() != "route   v4:192.0.2.1" {
		t.Fatalf("challenge: %d %q", w.Code, w.Body.String())
	}
	if w := get("/v1/sync/7b0d1a5e-1d5e-4b7a-9c7e-0a1b2c3d4e5f"); w.Body.String() != "route 7b0d1a5e-1d5e-4b7a-9c7e-0a1b2c3d4e5f  v4:192.0.2.1" {
		t.Fatalf("job: %q", w.Body.String())
	}
	for _, path := range []string{"/v1/nothing", "/v1/sync/", "/v1/outbox/a/b/c", "/v1", "/", "/ui/", "/healthz/", "/v1//outbox"} {
		expectError(t, get(path), api.NotFound)
	}
	for path, allow := range map[string]string{
		"/v1/sync":                "POST",
		"/v1/outbox/x/ack":        "POST",
		"/v1/pair/complete":       "POST",
		"/v1/sync/challenge/../x": "",
	} {
		w := serve(h, request("DELETE", "bridge.example.com", path, nil, "CF-Connecting-IP", "192.0.2.1"))
		if allow == "" {
			expectError(t, w, api.NotFound)
			continue
		}
		expectError(t, w, api.MethodNotAllowed)
		if w.Header().Get("Allow") != allow {
			t.Fatalf("%s: Allow %q", path, w.Header().Get("Allow"))
		}
	}
	// A path served by GET under /v1/: POST names GET.
	w := serve(h, request("POST", "bridge.example.com", "/v1/sync/challenge", nil, "CF-Connecting-IP", "192.0.2.1"))
	expectError(t, w, api.MethodNotAllowed)
	if w.Header().Get("Allow") != "GET" {
		t.Fatalf("Allow %q", w.Header().Get("Allow"))
	}
	// Outside /v1/ another method is simply not served.
	expectError(t, serve(h, request("POST", "bridge.example.com", "/eb/callback", nil, "CF-Connecting-IP", "192.0.2.1")), api.NotFound)

	// Every answer carries the headers, errors included.
	for _, w := range []*httptest.ResponseRecorder{get("/v1/outbox"), get("/nothing"), get("/healthz"),
		serve(h, request("GET", "other.example.com", "/v1/outbox", nil))} {
		for _, name := range everyAnswerHeaders {
			if w.Header().Get(name) == "" {
				t.Fatalf("answer %d lacks %s", w.Code, name)
			}
		}
	}
	// A request without its client address is refused, the health check included.
	expectError(t, serve(h, request("GET", "bridge.example.com", "/v1/outbox", nil)), api.InvalidRequest)
	expectError(t, serve(h, request("GET", "bridge.example.com", "/healthz", nil)), api.InvalidRequest)
	expectError(t, serve(h, request("GET", "localhost", "/healthz", nil)), api.InvalidRequest)
	// A route not built yet answers 503.
	expectError(t, serve(PhoneHandler(s, Routes(), nil, nil), request("GET", "bridge.example.com", "/eb/callback", nil, "CF-Connecting-IP", "192.0.2.1")), api.Unavailable)
}

func TestDuplicateHeaders(t *testing.T) {
	t.Parallel()
	s := settings(t, Caddy)
	h := PhoneHandler(s, echoRoutes(), nil, nil)
	for _, name := range []string{"Content-Type", "Authorization", "Idempotency-Key", "Range", "X-LNB-Signature"} {
		// Control: once passes.
		if w := serve(h, request("GET", "bridge.example.com", "/v1/outbox", nil, xff, "192.0.2.1", name, "a")); w.Code != 200 {
			t.Fatalf("%s once: %d", name, w.Code)
		}
		expectError(t, serve(h, request("GET", "bridge.example.com", "/v1/outbox", nil, xff, "192.0.2.1", name, "a", name, "a")), api.InvalidRequest)
	}
	// Two Host or Content-Length headers never reach the handler: net/http refuses them on the wire.
	f := startFront(t, Caddy, false)
	for _, raw := range []string{
		"GET /healthz HTTP/1.1\r\nHost: localhost\r\nHost: localhost\r\n\r\n",
		"POST /v1/sync HTTP/1.1\r\nHost: bridge.example.com\r\nX-Forwarded-For: 192.0.2.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}",
	} {
		if status := rawStatus(t, f.Addr(PhonePort), raw); status != 400 {
			t.Fatalf("%q: %d", raw, status)
		}
	}
	if status := rawStatus(t, f.Addr(PhonePort), "GET /healthz HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 192.0.2.1\r\n\r\n"); status != 200 {
		t.Fatalf("control: %d", status)
	}
}

func TestBodies(t *testing.T) {
	t.Parallel()
	s := settings(t, Caddy)
	h := PhoneHandler(s, echoRoutes(), nil, nil)
	post := func(path string, body []byte, chunked bool, headers ...string) *httptest.ResponseRecorder {
		r := request("POST", "bridge.example.com", path, bytes.NewReader(body), append([]string{xff, "192.0.2.1", "Content-Type", "application/json"}, headers...)...)
		if chunked {
			r.ContentLength = -1
			r.TransferEncoding = []string{"chunked"}
		}
		return serve(h, r)
	}
	for path, limit := range map[string]int{"/v1/pair/complete": 2 << 10, "/v1/sync": 8 << 10,
		"/v1/outbox/x/ack": 1 << 10, "/v1/outbox/x/reject": 32 << 10} {
		// Control: exactly the cap passes, declared or not.
		for _, chunked := range []bool{false, true} {
			if w := post(path, make([]byte, limit), chunked); w.Code != 200 || w.Body.String() != fmt.Sprintf("read %d", limit) {
				t.Fatalf("%s at the cap (chunked %v): %d %q", path, chunked, w.Code, w.Body.String())
			}
			expectError(t, post(path, make([]byte, limit+1), chunked), api.PayloadTooLarge)
		}
	}
	expectError(t, post("/v1/sync", []byte("{}"), false, "Content-Type", "text/plain"), api.InvalidRequest)
	r := request("POST", "bridge.example.com", "/v1/sync", strings.NewReader("{}"), xff, "192.0.2.1", "Content-Type", "application/json; charset=utf-8")
	expectError(t, serve(h, r), api.InvalidRequest)
	// A route that takes no body refuses one.
	r = request("GET", "bridge.example.com", "/v1/outbox", strings.NewReader("x"), xff, "192.0.2.1")
	expectError(t, serve(h, r), api.InvalidRequest)
	r = request("GET", "bridge.example.com", "/v1/outbox", strings.NewReader(""), xff, "192.0.2.1")
	r.ContentLength, r.TransferEncoding = -1, []string{"chunked"}
	expectError(t, serve(h, r), api.InvalidRequest)
}

// --- the listeners ---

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

type running struct {
	*Front
	log *syncBuffer
}

func startFront(t *testing.T, profile Profile, loopback bool) running {
	t.Helper()
	s := settings(t, profile)
	s.AdminLoopback = loopback
	buf := &syncBuffer{}
	f := &Front{Settings: s, Phone: PhoneHandler(s, echoRoutes(), nil, nil), Log: log.New(buf, "front: ", 0)}
	lns, err := f.Listen(Addrs{Phone: "127.0.0.1:0", Admin: "127.0.0.1:0", AdminLoopback: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Serve(ctx, lns) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return running{f, buf}
}

func rawStatus(t *testing.T, addr net.Addr, raw string) int {
	t.Helper()
	conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, raw); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestLoopbackPortOnlyWhenAsked(t *testing.T) {
	t.Parallel()
	off := startFront(t, Caddy, false)
	if off.Addr(AdminLoopbackPort) != nil || off.Addr(AdminPort) == nil || off.Addr(PhonePort) == nil {
		t.Fatal("8789 listens without LNB_ADMIN_LOOPBACK=1, or another port doesn't")
	}
	// Control: with the setting, it listens.
	on := startFront(t, Cloudflare, true)
	if on.Addr(AdminLoopbackPort) == nil {
		t.Fatal("8789 doesn't listen with LNB_ADMIN_LOOPBACK=1")
	}
}

// An admin connection front could not hand over is answered by front itself, and closed.
func TestAdminConnectionAnsweredWhenNoVault(t *testing.T) {
	t.Parallel()
	f := startFront(t, Caddy, true)
	for port, host := range map[Port]string{AdminPort: "bridge-admin.example.com", AdminLoopbackPort: "127.0.0.1:8788"} {
		conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", f.Addr(port).String())
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.WriteString(conn, "GET /ui/ HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 503 || resp.Header.Get("X-Frame-Options") != "DENY" || !resp.Close {
			t.Fatalf("port %d: %d, close %v", port, resp.StatusCode, resp.Close)
		}
		// The connection is closed after the one answer.
		if _, err := io.ReadAll(conn); err != nil {
			t.Fatalf("port %d: %v", port, err)
		}
		_ = conn.Close()
	}
}

// The handover gets the connection unread: what the client sent is all still there.
func TestAdminConnectionHandedOverUnread(t *testing.T) {
	t.Parallel()
	s := settings(t, Caddy)
	got := make(chan string, 1)
	f := &Front{Settings: s, Phone: PhoneHandler(s, echoRoutes(), nil, nil), Admin: func(_ context.Context, file *os.File, port Port) error {
		c, err := net.FileConn(file)
		if err != nil {
			return err
		}
		go func() {
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			b := make([]byte, 64)
			n, _ := io.ReadAtLeast(c, b, len("hello from the browser"))
			got <- fmt.Sprintf("%d:%s", port, b[:n])
			_, _ = io.WriteString(c, "vault answers")
		}()
		return nil
	}}
	lns, err := f.Listen(Addrs{Phone: "127.0.0.1:0", Admin: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = f.Serve(ctx, lns) }()
	conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", f.Addr(AdminPort).String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = io.WriteString(conn, "hello from the browser")
	if g := <-got; g != "8788:hello from the browser" {
		t.Fatalf("handed over: %q", g)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if b, _ := io.ReadAll(conn); string(b) != "vault answers" {
		t.Fatalf("answer %q", b)
	}
}

// Before setup, front answers every admin connection itself with the one fixed page, on both admin
// ports, and closes it; it hands nothing over. A name that is not the port's answers 403, as on every
// port. Once a vault exists, the next connection is handed over.
func TestFixedPageBeforeSetup(t *testing.T) {
	t.Parallel()
	s := settings(t, Cloudflare)
	s.AdminLoopback = true
	var setUp atomic.Bool
	var handed atomic.Int32
	f := &Front{Settings: s, Phone: PhoneHandler(s, echoRoutes(), nil, nil), SetUp: setUp.Load,
		Admin: func(_ context.Context, file *os.File, _ Port) error {
			handed.Add(1)
			c, err := net.FileConn(file)
			if err != nil {
				return err
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nvault")
			}()
			return nil
		}}
	lns, err := f.Listen(Addrs{Phone: "127.0.0.1:0", Admin: "127.0.0.1:0", AdminLoopback: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = f.Serve(ctx, lns) }()

	get := func(port Port, request string) (int, string, bool) {
		conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", f.Addr(port).String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.WriteString(conn, request)
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		// Front closes the connection after its one answer.
		rest, err := io.ReadAll(br)
		closed := err == nil && len(rest) == 0
		return resp.StatusCode, string(body), closed
	}
	var first string
	for port, host := range map[Port]string{AdminPort: "bridge-admin.example.com", AdminLoopbackPort: "localhost:8788"} {
		for _, req := range []string{
			"GET /ui/ HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
			"POST /ui/signin HTTP/1.1\r\nHost: " + host + "\r\nContent-Length: 3\r\n\r\nabc",
			"GET /anything HTTP/1.1\r\nHost: " + host + "\r\nConnection: keep-alive\r\n\r\n",
		} {
			status, body, closed := get(port, req)
			if first == "" {
				first = body
			}
			if status != http.StatusServiceUnavailable || body != first || !strings.Contains(body, "lnbridge setup") || !closed {
				t.Fatalf("port %d before setup: %d %q, closed %v", port, status, body, closed)
			}
		}
		for _, req := range []string{
			"POST /ui/signin HTTP/1.1\r\nHost: elsewhere.example\r\nContent-Length: 3\r\n\r\nabc",
			"GET /anything HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n",
		} {
			status, body, closed := get(port, req)
			if status != http.StatusForbidden || body != string(api.ForbiddenHost.Body()) || !closed {
				t.Fatalf("port %d before setup, another name: %d %q, closed %v", port, status, body, closed)
			}
		}
	}
	if handed.Load() != 0 {
		t.Fatalf("%d connections handed over before setup", handed.Load())
	}
	// Control: once a vault exists, the connection goes to the vault process.
	setUp.Store(true)
	for _, port := range []Port{AdminPort, AdminLoopbackPort} {
		if status, body, _ := get(port, "GET /ui/ HTTP/1.1\r\nHost: bridge-admin.example.com\r\n\r\n"); status != 200 || body != "vault" {
			t.Fatalf("port %d after setup: %d %q", port, status, body)
		}
	}
	if handed.Load() != 2 {
		t.Fatalf("%d connections handed over after setup, want 2", handed.Load())
	}
}

// No request header reaches a log, whatever the request.
func TestNoRequestHeaderInLog(t *testing.T) {
	t.Parallel()
	f := startFront(t, Caddy, false)
	const marker = "zzsecretmarker"
	for _, raw := range []string{
		"GET /v1/outbox HTTP/1.1\r\nHost: bridge.example.com\r\nAuthorization: Bearer " + marker + "\r\nX-Forwarded-For: 192.0.2.1\r\n\r\n",
		"GET /v1/outbox HTTP/1.1\r\nHost: " + marker + ".example.com\r\n\r\n",
		"GET /v1/outbox HTTP/1.1\r\nHost: bridge.example.com\r\nX-Forwarded-For: " + marker + "\r\n\r\n",
		"GET /v1/outbox HTTP/1.1\r\nHost: bridge.example.com\r\nBad Header " + marker + "\r\n\r\n",
		"GET /v1/outbox HTTP/1.1\r\nHost: bridge.example.com\r\nX-Big: " + strings.Repeat(marker, 2000) + "\r\n\r\n",
	} {
		_ = rawStatus(t, f.Addr(PhonePort), raw)
	}
	// An admin connection front answers itself logs why.
	conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", f.Addr(AdminPort).String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "GET /ui/ HTTP/1.1\r\nHost: bridge-admin.example.com\r\nCookie: "+marker+"\r\n\r\n")
	_, _ = io.ReadAll(conn)
	_ = conn.Close()
	logged := f.log.String()
	// Control: the log works and holds the admin line.
	if !strings.Contains(logged, "admin port 8788") {
		t.Fatalf("log %q", logged)
	}
	if strings.Contains(logged, marker) {
		t.Fatalf("a request header reached the log: %q", logged)
	}
}

// An admin connection refused by a limit is answered 429 with Retry-After, by front.
func TestAdminLimitAnswer(t *testing.T) {
	t.Parallel()
	s := settings(t, Caddy)
	f := &Front{Settings: s, Phone: PhoneHandler(s, echoRoutes(), nil, nil), Admin: func(context.Context, *os.File, Port) error {
		return &Refused{RetryAfter: 2500 * time.Millisecond}
	}}
	lns, err := f.Listen(Addrs{Phone: "127.0.0.1:0", Admin: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = f.Serve(ctx, lns) }()
	conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", f.Addr(AdminPort).String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn, "GET /ui/ HTTP/1.1\r\nHost: bridge-admin.example.com\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 429 || resp.Header.Get("Retry-After") != "3" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
}

type readCountListener struct {
	net.Listener
	reads *atomic.Int64
}

func (l *readCountListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		return c, nil
	}
	return &readCountConn{TCPConn: tcp, reads: l.reads}, nil
}

type readCountConn struct {
	*net.TCPConn
	reads *atomic.Int64
}

func (c *readCountConn) Read(p []byte) (int, error) {
	c.reads.Add(1)
	return c.TCPConn.Read(p)
}

// Front reads no byte of a handed admin connection; control: before setup front answers the
// connection itself and reads the request.
func TestAdminHandoverReadsNoByte(t *testing.T) {
	t.Parallel()
	s := settings(t, Caddy)
	var setUp atomic.Bool
	var reads atomic.Int64
	f := &Front{
		Settings: s,
		Phone:    PhoneHandler(s, echoRoutes(), nil, nil),
		SetUp:    setUp.Load,
		Admin: func(_ context.Context, file *os.File, _ Port) error {
			c, err := net.FileConn(file)
			if err != nil {
				return err
			}
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				req, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil {
					return
				}
				_ = req.Body.Close()
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}()
			return nil
		},
	}
	lns, err := f.Listen(Addrs{Phone: "127.0.0.1:0", Admin: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	lns[AdminPort] = &readCountListener{Listener: lns[AdminPort], reads: &reads}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = f.Serve(ctx, lns) }()

	// Control: before setup, front answers itself and therefore calls Read on the connection.
	send := func() int {
		conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", f.Addr(AdminPort).String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(conn, "GET /ui/ HTTP/1.1\r\nHost: bridge-admin.example.com\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := send(); code != 503 {
		t.Fatalf("before setup: %d, want 503", code)
	}
	if reads.Load() == 0 {
		t.Fatal("control: expected front to read the connection when answering before setup")
	}

	// After setup: front hands the connection over unread (0 Read calls).
	setUp.Store(true)
	reads.Store(0)
	if code := send(); code != 200 {
		t.Fatalf("after setup: %d, want 200", code)
	}
	if n := reads.Load(); n != 0 {
		t.Fatalf("front called Read %d times on a handed connection, want 0", n)
	}
}
