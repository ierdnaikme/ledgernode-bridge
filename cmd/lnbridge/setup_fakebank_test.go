//go:build fakebank

package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

// lightArgon2Env keeps the passphrase slots that vault processes make in tests cheap.
const lightArgon2Env = "LNB_TEST_ARGON2_KIB=8192"

// adminGet sends one request to an admin port and returns the status and body.
func adminGet(t *testing.T, addr string) (int, string) {
	t.Helper()
	conn, err := new(net.Dialer).DialContext(context.Background(), "tcp", addr)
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
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, string(body)
}

func envValue(env []string, name string) string {
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, name+"="); ok {
			return v
		}
	}
	return ""
}

// generatedPassphrase matches what setup shows: six groups of four symbols.
var generatedPassphrase = regexp.MustCompile(`\n    ([0-9a-z]{4}(?:-[0-9a-z]{4}){5})\r?\n`)

// setupThroughTerminal runs `lnbridge setup` as the owner would and returns the passphrase it showed.
func setupThroughTerminal(t *testing.T, env []string) string {
	t.Helper()
	term := client(t, env, "setup")
	term.Expect("confirm you saved it: $")
	m := generatedPassphrase.FindStringSubmatch(term.Output())
	if m == nil {
		t.Fatalf("no passphrase shown: %q", term.Output())
	}
	// A wrong answer first: it asks again and creates nothing yet.
	term.Type(m[1] + "x\r")
	term.Expect("not the passphrase shown above")
	term.Expect("confirm you saved it: $")
	term.Type(m[1] + "\r")
	term.Expect("The vault is created")
	if status := term.Wait(); status != 0 {
		t.Fatalf("setup: status %d, terminal %q", status, term.Output())
	}
	if strings.Count(term.Output(), m[1]) != 1 {
		t.Fatalf("the passphrase shows %d times, want once (the answers are not echoed): %q", strings.Count(term.Output(), m[1]), term.Output())
	}
	return m[1]
}

// Before setup every admin connection gets front's fixed page and no vault process starts; setup
// shows a passphrase that opens the vault it creates; a second setup is refused; afterwards the
// admin connection is handed over.
func TestServeSetup(t *testing.T) {
	t.Parallel()
	env, log := startServe(t, lightArgon2Env)
	root := vaultfs.Root{Data: envValue(env, "LNB_TEST_DATA"), Identity: envValue(env, "LNB_TEST_IDENTITY")}
	admin := portAddr(t, log, "8788")
	status, page := adminGet(t, admin)
	if status != 503 || !strings.Contains(page, "lnbridge setup") {
		t.Fatalf("before setup: %d %q", status, page)
	}
	if strings.Contains(log.String(), "the vault process ended") {
		t.Fatal("a vault process started for an admin connection before setup")
	}

	pass := setupThroughTerminal(t, env)
	log.waitFor(t, "the vault process ended", 1)
	if !root.HasVault() {
		t.Fatal("setup created no vault")
	}
	s, err := vault.Open(t.Context(), root, vault.Passphrase([]byte(pass)), time.Now())
	if err != nil {
		t.Fatalf("the shown passphrase doesn't open the vault: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	pointer, err := os.ReadFile(root.PointerPath())
	if err != nil {
		t.Fatal(err)
	}

	// A second setup is refused and changes nothing.
	term := client(t, env, "setup")
	if status := term.Wait(); status != 1 || !strings.Contains(term.Output(), "set up already") {
		t.Fatalf("second setup: status %d, terminal %q", status, term.Output())
	}
	if generatedPassphrase.MatchString(term.Output()) {
		t.Fatalf("a second setup showed a passphrase: %q", term.Output())
	}
	if again, err := os.ReadFile(root.PointerPath()); err != nil || string(again) != string(pointer) {
		t.Fatalf("the second setup changed the pointer: %v", err)
	}
	log.waitFor(t, "the vault process ended", 2)

	// The handover after setup: the vault process takes the connection and serves the admin page
	// (without a client address header it answers 400 invalid_request, not the fixed setup page).
	status, page = adminGet(t, admin)
	if status != 400 || strings.Contains(page, "lnbridge setup") {
		t.Fatalf("after setup: %d %q", status, page)
	}
	log.waitFor(t, "started a vault process", 3)
}

// Typing the passphrase back wrong three times creates nothing, and Ctrl-C at the prompt does the same.
func TestServeSetupNotConfirmed(t *testing.T) {
	t.Parallel()
	env, log := startServe(t, lightArgon2Env)
	root := vaultfs.Root{Data: envValue(env, "LNB_TEST_DATA"), Identity: envValue(env, "LNB_TEST_IDENTITY")}
	term := client(t, env, "setup")
	for range 3 {
		term.Expect("confirm you saved it: $")
		term.Type("y7sf-7x7n-yvvz-hyft-zfyf-vzqz\r")
		term.Expect("not the passphrase shown above")
	}
	if status := term.Wait(); status != 1 || !strings.Contains(term.Output(), "Nothing was created") {
		t.Fatalf("status %d, terminal %q", status, term.Output())
	}
	if root.HasVault() {
		t.Fatal("a vault exists after an unconfirmed setup")
	}
	log.waitFor(t, "the vault process ended", 1)

	term = client(t, env, "setup")
	term.Expect("confirm you saved it: $")
	term.Type("\x03")
	if status := term.Wait(); status != 130 {
		t.Fatalf("Ctrl-C: status %d", status)
	}
	log.waitFor(t, "the vault process ended", 2)
	if root.HasVault() {
		t.Fatal("a vault exists after Ctrl-C")
	}
	// Control: the same server sets up when the passphrase is typed back.
	setupThroughTerminal(t, env)
	if !root.HasVault() {
		t.Fatal("no vault after a confirmed setup")
	}
}
