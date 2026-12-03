//go:build fakebank

package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"regexp"
	"testing"
	"time"
)

// portAddr reads the address front logged for a port.
func portAddr(t *testing.T, log *syncBuffer, port string) string {
	t.Helper()
	log.waitFor(t, "front: ready", 1)
	m := regexp.MustCompile(`port ` + port + ` listens on (\S+)`).FindStringSubmatch(log.String())
	if m == nil {
		t.Fatalf("no address for %s in %q", port, log.String())
	}
	return m[1]
}

func TestServeHealthAndAdminWithoutPage(t *testing.T) {
	t.Parallel()
	_, log := startServe(t)
	addr := portAddr(t, log, "8787")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "localhost"
	req.Header.Set("X-Forwarded-For", "192.0.2.1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != `{"status":"ok"}` {
		t.Fatalf("health: %d %q", resp.StatusCode, body)
	}
	// The health check starts no vault process.
	if regexp.MustCompile(`the vault process ended`).MatchString(log.String()) {
		t.Fatal("a vault process ran for the health check")
	}

	// The vault process has no admin page yet: front answers the connection itself, and the vault
	// process it started ends.
	conn, err := new(net.Dialer).DialContext(context.Background(), "tcp", portAddr(t, log, "8788"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn, "GET /ui/ HTTP/1.1\r\nHost: bridge-admin.example.com\r\n\r\n")
	resp, err = http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 503 {
		t.Fatalf("admin: %d", resp.StatusCode)
	}
	log.waitFor(t, "the vault process ended", 1)
}

// The limits stand in front of every route: the 31st request a minute from one address is refused.
func TestServeLimitsStrangers(t *testing.T) {
	t.Parallel()
	_, log := startServe(t)
	addr := portAddr(t, log, "8787")
	status := func() int {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/v1/outbox", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "bridge.example.com"
		req.Header.Set("X-Forwarded-For", "192.0.2.77")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	for i := range 30 {
		// The route isn't built yet, which answers 503; the limit is what this test is about.
		if s := status(); s != 503 {
			t.Fatalf("request %d: %d", i+1, s)
		}
	}
	if s := status(); s != 429 {
		t.Fatalf("31st: %d", s)
	}
}
