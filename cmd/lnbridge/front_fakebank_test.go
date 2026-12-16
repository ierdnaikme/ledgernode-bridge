//go:build fakebank

package main

import (
	"io"
	"net/http"
	"regexp"
	"testing"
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

func TestServeHealth(t *testing.T) {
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
		// No vault, so no phone: 401. The limit is what this test is about.
		if s := status(); s != 401 {
			t.Fatalf("request %d: %d", i+1, s)
		}
	}
	if s := status(); s != 429 {
		t.Fatalf("31st: %d", s)
	}
}
