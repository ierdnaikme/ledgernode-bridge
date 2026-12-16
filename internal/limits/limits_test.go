package limits

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)} }

func TestCounterWindowAndRetryAfter(t *testing.T) {
	t.Parallel()
	c := newClock()
	n := NewCounter(3, time.Minute, 10, c.now)
	for i := range 3 {
		if ok, _ := n.Allow("a"); !ok {
			t.Fatalf("event %d refused", i+1)
		}
	}
	c.add(20 * time.Second)
	ok, wait := n.Allow("a")
	if ok || wait != 40*time.Second || RetryAfter(wait) != 40 {
		t.Fatalf("fourth: %v, %v", ok, wait)
	}
	// Another key has its own count.
	if ok, _ := n.Allow("b"); !ok {
		t.Fatal("another key refused")
	}
	c.add(40 * time.Second)
	if ok, _ := n.Allow("a"); !ok {
		t.Fatal("refused in a new window")
	}
	if RetryAfter(time.Millisecond) != 1 || RetryAfter(1500*time.Millisecond) != 2 {
		t.Fatal("RetryAfter rounds up, at least 1")
	}
	// Blocked asks without counting.
	m := NewCounter(2, time.Minute, 10, c.now)
	m.Add("x")
	if b, _ := m.Blocked("x"); b {
		t.Fatal("blocked below the limit")
	}
	m.Add("x")
	if b, wait := m.Blocked("x"); !b || wait != time.Minute {
		t.Fatalf("at the limit: %v %v", b, wait)
	}
	for range 5 {
		_, _ = m.Blocked("x")
	}
	c.add(time.Minute)
	if b, _ := m.Blocked("x"); b {
		t.Fatal("blocked after the window")
	}
	// A clock that goes back before the window's start ends the window, for Blocked as for Allow.
	m.Add("y")
	m.Add("y")
	if b, _ := m.Blocked("y"); !b {
		t.Fatal("control: not blocked at the limit")
	}
	c.add(-time.Hour)
	if b, wait := m.Blocked("y"); b {
		t.Fatalf("blocked after the clock went back an hour, for %v", wait)
	}
}

// A full table drops its oldest entry, never refuses a new key.
func TestCounterDropsOldest(t *testing.T) {
	t.Parallel()
	c := newClock()
	n := NewCounter(1, time.Minute, 4, c.now)
	for i := range 4 {
		n.Allow(fmt.Sprint(i))
		c.add(time.Second)
	}
	if ok, _ := n.Allow("new"); !ok || n.Len() != 4 {
		t.Fatalf("a new key in a full table: %v, %d keys", ok, n.Len())
	}
	// "0" was the oldest and is forgotten: its count starts again.
	if ok, _ := n.Allow("0"); !ok {
		t.Fatal("the oldest entry was kept")
	}
	// Control: "2" was not dropped (the one dropped for "0" was "1"), and is still at its limit.
	if ok, _ := n.Allow("2"); ok {
		t.Fatal("a newer entry was dropped")
	}
}

const tokenHeader = "Authorization"

func phone(t *testing.T, c *clock) (http.Handler, *Limits) {
	t.Helper()
	s, err := front.SettingsFrom(func(k string) string {
		return map[string]string{front.EnvProfile: "caddy", front.EnvPhoneHost: "bridge.example.com",
			front.EnvAdminHost: "bridge-admin.example.com"}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	l := New(c.now)
	routes := front.Routes()
	for i := range routes {
		routes[i].Auth = front.AuthNone
		routes[i].Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	}
	valid := func(r *http.Request) (string, bool) {
		if r.Header.Get(tokenHeader) == "Bearer the-phone" {
			return "the-phone", true
		}
		return "", false
	}
	return front.PhoneHandler(s, routes, l.PhoneGate(valid), nil), l
}

func get(h http.Handler, addr, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), "GET", "http://bridge.example.com/v1/outbox", nil)
	r.Host = "bridge.example.com"
	r.Header.Set("X-Forwarded-For", addr)
	if token != "" {
		r.Header.Set(tokenHeader, "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func expectLimited(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != 429 || w.Body.String() != string(api.RateLimited.Body()) || w.Header().Get("Retry-After") == "" {
		t.Fatalf("want 429 with Retry-After, got %d %q %q", w.Code, w.Body.String(), w.Header().Get("Retry-After"))
	}
}

func TestStrangersPerAddress(t *testing.T) {
	t.Parallel()
	c := newClock()
	h, _ := phone(t, c)
	for i := range StrangersPerMinute {
		if w := get(h, "192.0.2.1", "stolen-or-wrong"); w.Code != 204 {
			t.Fatalf("request %d: %d", i+1, w.Code)
		}
	}
	expectLimited(t, get(h, "192.0.2.1", ""))
	// Control: another address, and the phone's valid token from the same address, still pass.
	if w := get(h, "192.0.2.2", ""); w.Code != 204 {
		t.Fatalf("another address: %d", w.Code)
	}
	if w := get(h, "192.0.2.1", "the-phone"); w.Code != 204 {
		t.Fatalf("the phone from a limited address: %d", w.Code)
	}
	// IPv6 counts per /64: another address in the same /64 is limited too.
	for range StrangersPerMinute {
		get(h, "2001:db8:5:6::1", "")
	}
	expectLimited(t, get(h, "2001:db8:5:6:ffff::2", ""))
	if w := get(h, "2001:db8:5:7::1", ""); w.Code != 204 {
		t.Fatalf("another /64: %d", w.Code)
	}
	c.add(time.Minute)
	if w := get(h, "192.0.2.1", ""); w.Code != 204 {
		t.Fatalf("next minute: %d", w.Code)
	}
}

// 4,096 stranger addresses at their limit fill the table, and don't slow the phone, whose own count
// still stops it at the 121st request of a minute.
func TestStrangersDontSlowThePhone(t *testing.T) {
	t.Parallel()
	c := newClock()
	h, l := phone(t, c)
	for i := range MaxKeys {
		key := fmt.Sprintf("v4:10.%d.%d.%d", i>>16&255, i>>8&255, i&255)
		for range StrangersPerMinute + 1 {
			l.Strangers.Allow(key)
		}
	}
	if l.Strangers.Len() != MaxKeys {
		t.Fatalf("%d keys", l.Strangers.Len())
	}
	// A stranger at its limit is refused over HTTP too.
	for range StrangersPerMinute {
		get(h, "192.0.2.200", "")
	}
	expectLimited(t, get(h, "192.0.2.200", ""))

	start := time.Now()
	for i := range TokenPerMinute {
		if w := get(h, "192.0.2.50", "the-phone"); w.Code != 204 {
			t.Fatalf("the phone's request %d: %d", i+1, w.Code)
		}
	}
	took := time.Since(start)
	expectLimited(t, get(h, "192.0.2.50", "the-phone"))
	// The table's size doesn't show in the phone's time: compare with the same requests on an empty one.
	h2, _ := phone(t, newClock())
	start = time.Now()
	for range TokenPerMinute {
		get(h2, "192.0.2.50", "the-phone")
	}
	empty := time.Since(start)
	t.Logf("120 phone requests: %v beside 4,096 strangers, %v alone", took, empty)
	if took > 10*empty+50*time.Millisecond {
		t.Fatalf("the phone slowed from %v to %v", empty, took)
	}
	c.add(time.Minute)
	if w := get(h, "192.0.2.50", "the-phone"); w.Code != 204 {
		t.Fatalf("the phone next minute: %d", w.Code)
	}
}

func TestPairingFailures(t *testing.T) {
	t.Parallel()
	c := newClock()
	l := New(c.now)
	for range PairingFailures - 1 {
		l.Pairing.Add("v4:192.0.2.1")
	}
	// Control: below ten failures the client may still try.
	if b, _ := l.Pairing.Blocked("v4:192.0.2.1"); b {
		t.Fatal("blocked at nine failures")
	}
	l.Pairing.Add("v4:192.0.2.1")
	if b, _ := l.Pairing.Blocked("v4:192.0.2.1"); !b {
		t.Fatal("not blocked at ten failures")
	}
}

func TestAdminAdmission(t *testing.T) {
	t.Parallel()
	c := newClock()
	l := New(c.now)
	// Six processes a minute may start for the page.
	for i := range AdminStartsPerMinute {
		if err := l.AdmitAdmin(true); err != nil {
			t.Fatalf("start %d: %v", i+1, err)
		}
		l.AdminProcessEnded()
	}
	var refused *front.Refused
	if err := l.AdmitAdmin(true); !errors.As(err, &refused) || refused.RetryAfter <= 0 {
		t.Fatalf("seventh start: %v", err)
	}
	// Control: a connection that joins a running process starts nothing and passes.
	if err := l.AdmitAdmin(false); err != nil {
		t.Fatalf("joining: %v", err)
	}
	l.AdminProcessEnded()
	// Sixteen held at once.
	for i := range AdminConnections {
		if err := l.AdmitAdmin(false); err != nil {
			t.Fatalf("connection %d: %v", i+1, err)
		}
	}
	if err := l.AdmitAdmin(false); !errors.As(err, &refused) {
		t.Fatalf("seventeenth: %v", err)
	}
	l.AdminClosed()
	if err := l.AdmitAdmin(false); err != nil {
		t.Fatalf("after one closed: %v", err)
	}
	l.AdminProcessEnded()
	if l.AdminHeld() != 0 {
		t.Fatal("the connections outlived their process")
	}
	c.add(time.Minute)
	if err := l.AdmitAdmin(true); err != nil {
		t.Fatalf("a start next minute: %v", err)
	}
}

// Failed sign-ins are reported by the vault process over the link and counted by front, which a vault
// process that exits can't forget.
func TestSignInFailuresOverTheLink(t *testing.T) {
	t.Parallel()
	c := newClock()
	l := New(c.now)
	reported := make(chan struct{}, 16)
	sv := vaultproc.NewSupervisor(func() (vaultproc.Process, error) {
		a, b, err := link.Pair()
		if err != nil {
			return vaultproc.Process{}, err
		}
		frontEnd, _ := link.New(a)
		end, _ := link.New(b)
		life := vaultproc.NewLife(vaultproc.DefaultLimits(), nil)
		s := vaultproc.NewServer(end, life, "test", nil)
		// A sign-in page, as phase 1 builds it later: each request holds the process open while it
		// asks front, and reports a failure.
		s.Handle("signin", func(m link.Message) link.Message {
			w, err := life.Begin(vaultproc.KindAdmin, "sign-in")
			if err != nil {
				return vaultproc.Refuse(err)
			}
			go func() {
				defer w.End()
				wait, err := CheckSignIn(w.Context(), s, string(m.Body))
				if err != nil {
					t.Error(err)
					return
				}
				if wait == 0 {
					_ = ReportSignInFailure(s, string(m.Body))
				}
				reported <- struct{}{}
			}()
			return link.Message{Kind: "signin"}
		})
		done := make(chan struct{})
		go func() { _ = s.Serve(context.Background()); _ = end.Close(); close(done) }()
		var once sync.Once
		return vaultproc.Process{Link: frontEnd,
			Wait: func() error { once.Do(func() { <-done; _ = frontEnd.Close() }); return nil },
			Kill: func() error { return end.Close() }}, nil
	}, nil)
	sv.OnRequest = l.OnVaultRequest
	sv.OnMessage = func(m link.Message) {
		if !l.OnVaultMessage(m) {
			t.Errorf("unknown message %q", m.Kind)
		}
	}
	t.Cleanup(sv.Stop)
	try := func(client string) {
		t.Helper()
		if _, err := sv.Call(t.Context(), link.Message{Kind: "signin", Body: []byte(client)}, true); err != nil {
			t.Fatal(err)
		}
		<-reported
	}
	for range SignInFailures {
		try("v4:192.0.2.1")
	}
	// Every failure came from a process that has since ended; front still counts them.
	deadline := time.Now().Add(5 * time.Second)
	for sv.Running() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	t.Logf("%d failures from %d vault processes", SignInFailures, sv.Starts())
	if b, wait := l.SignIns.Blocked("v4:192.0.2.1"); !b || wait <= 0 {
		t.Fatal("five failed sign-ins don't block the sixth")
	}
	answer := l.OnVaultRequest(link.Message{Kind: KindSignInCheck, Body: []byte("v4:192.0.2.1")})
	if answer.Kind != KindSignInCheck || string(answer.Body) != "60" {
		t.Fatalf("check at the limit: %q %q", answer.Kind, answer.Body)
	}
	// Control: another address may still sign in; the first may again after the minute, with no lockout.
	if answer := l.OnVaultRequest(link.Message{Kind: KindSignInCheck, Body: []byte("v4:192.0.2.2")}); len(answer.Body) != 0 {
		t.Fatalf("another address: %q", answer.Body)
	}
	c.add(time.Minute)
	if b, _ := l.SignIns.Blocked("v4:192.0.2.1"); b {
		t.Fatal("still blocked after the minute")
	}
}

// The admin-closed report lowers the count of held connections.
func TestAdminClosedReport(t *testing.T) {
	t.Parallel()
	l := New(nil)
	if err := l.AdmitAdmin(true); err != nil {
		t.Fatal(err)
	}
	if !l.OnVaultMessage(link.Message{Kind: KindAdminClosed}) || l.AdminHeld() != 0 {
		t.Fatalf("held %d", l.AdminHeld())
	}
	if l.OnVaultMessage(link.Message{Kind: "something-else"}) {
		t.Fatal("claimed an unknown message")
	}
	if a := l.OnVaultRequest(link.Message{Kind: "something-else"}); a.Kind != vaultproc.KindError {
		t.Fatalf("unknown request answered %q", a.Kind)
	}
}
