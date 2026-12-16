//go:build fakebank

package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

func runLocal(t *testing.T, env []string, args ...string) (int, string, string) {
	t.Helper()
	exe, baseEnv := self(t)
	cmd := exec.CommandContext(context.Background(), exe, args...) //nolint:gosec // test binary
	cmd.Env = append(baseEnv, env...)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			t.Fatal(err)
		}
	}
	return code, out.String(), errBuf.String()
}

func pairInVault(t *testing.T, root vaultfs.Root, pass string) wire.UUID {
	t.Helper()
	s, err := vault.Open(t.Context(), root, vault.Passphrase([]byte(pass)), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tp, err := vault.PairForTests(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return tp.RecipientID
}

// `revoke-phone` works with front stopped, and `status` reports the shut-out phone, the owed
// rotation, and "Front: not running".
func TestRevokePhoneAndStatusWithFrontStopped(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	idDir := t.TempDir()
	ctlDir := t.TempDir()
	root := vaultfs.Root{Data: dataDir, Identity: idDir}

	env := []string{
		"LNB_TEST_DATA=" + dataDir,
		"LNB_TEST_IDENTITY=" + idDir,
		"LNB_TEST_CONTROL_DIR=" + ctlDir,
	}

	// Before setup, with front stopped.
	code, out, stderr := runLocal(t, env, "status")
	if code != 0 || !strings.Contains(out, "Vault: not set up") || !strings.Contains(out, "Front: not running") {
		t.Fatalf("status before setup: code=%d out=%q err=%q", code, out, stderr)
	}

	// Set up a vault and pair a phone directly (no front running).
	lightArgon2.Do(vault.LightArgon2ForTests)
	const pass = "correct-horse-battery-staple-99"
	if _, err := vault.Setup(t.Context(), root, []byte(pass), time.Now()); err != nil {
		t.Fatal(err)
	}
	pairedID := pairInVault(t, root, pass)

	code, out, stderr = runLocal(t, env, "status")
	if code != 0 || !strings.Contains(out, "Phone: paired ("+pairedID.String()+")") || !strings.Contains(out, "Rotation owed: no") || !strings.Contains(out, "Front: not running") {
		t.Fatalf("status before revoke: code=%d out=%q err=%q", code, out, stderr)
	}

	// revoke-phone with front stopped.
	code, out, stderr = runLocal(t, env, "revoke-phone")
	if code != 0 || !strings.Contains(out, pairedID.String()) {
		t.Fatalf("revoke-phone: code=%d out=%q err=%q", code, out, stderr)
	}

	g, _, err := gate.Current(root)
	if err != nil {
		t.Fatal(err)
	}
	if !markers.Refused(root, g.ConnectorID, pairedID) {
		t.Fatal("marker not written by revoke-phone")
	}

	// status now reports shut out and rotation owed.
	code, out, stderr = runLocal(t, env, "status")
	if code != 0 || !strings.Contains(out, "Phone: shut out") || !strings.Contains(out, "Rotation owed: yes") {
		t.Fatalf("status after revoke: code=%d out=%q err=%q", code, out, stderr)
	}
}

// End-to-end `status`, `revoke-phone`, and `rotate` through `serve`: traffic times are reported per
// port, a forced owed rotation is shown by `status`, and `rotate` asks the passphrase and finishes it.
func TestServeStatusRevokeAndRotate(t *testing.T) {
	t.Parallel()
	env, log := startServe(t, lightArgon2Env)
	phoneAddr := portAddr(t, log, "8787")
	adminAddr := portAddr(t, log, "8788")

	// Before any requests, status shows front running with none for both ports.
	code, out, stderr := runLocal(t, env, "status")
	if code != 0 || !strings.Contains(out, "Last phone request (8787): none") || !strings.Contains(out, "Last admin request (8788): none") {
		t.Fatalf("status initial: code=%d out=%q err=%q", code, out, stderr)
	}

	pass := setupThroughTerminal(t, env)
	log.waitFor(t, "the vault process ended", 1)

	root := vaultfs.Root{Data: envValue(env, "LNB_TEST_DATA"), Identity: envValue(env, "LNB_TEST_IDENTITY")}
	pairedID := pairInVault(t, root, pass)

	// Hit 8787 and 8788 through the ingress header; status should report timestamps for both.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+phoneAddr+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "bridge.example.com"
	req.Header.Set("X-Forwarded-For", "198.51.100.1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	_, _ = adminGet(t, adminAddr)

	code, out, stderr = runLocal(t, env, "status")
	if code != 0 || strings.Contains(out, "Last phone request (8787): none") || strings.Contains(out, "Last admin request (8788): none") {
		t.Fatalf("status after traffic: code=%d out=%q err=%q", code, out, stderr)
	}
	if !strings.Contains(out, "Phone: paired ("+pairedID.String()+")") {
		t.Fatalf("status missing paired phone: %q", out)
	}

	// Revoke the phone to force an owed rotation.
	code, out, stderr = runLocal(t, env, "revoke-phone")
	if code != 0 {
		t.Fatalf("revoke-phone: code=%d out=%q err=%q", code, out, stderr)
	}
	code, out, stderr = runLocal(t, env, "status")
	if code != 0 || !strings.Contains(out, "Rotation owed: yes") || !strings.Contains(out, "Phone: shut out") {
		t.Fatalf("status after revoke: code=%d out=%q err=%q", code, out, stderr)
	}

	// Wrong passphrase is refused by rotate.
	term := client(t, env, "rotate")
	term.Expect("Passphrase: $")
	term.Type("wrong-passphrase\r")
	term.Expect("That passphrase opens nothing")
	if status := term.Wait(); status != 1 {
		t.Fatalf("rotate wrong pass: status %d, output %q", status, term.Output())
	}

	// Right passphrase finishes the owed rotation.
	term = client(t, env, "rotate")
	term.Expect("Passphrase: $")
	term.Type(pass + "\r")
	term.Expect("Rotation finished")
	if status := term.Wait(); status != 0 {
		t.Fatalf("rotate: status %d, output %q", status, term.Output())
	}

	// Status now shows no rotation owed and no phone paired.
	code, out, stderr = runLocal(t, env, "status")
	if code != 0 || !strings.Contains(out, "Rotation owed: no") || !strings.Contains(out, "Phone: not paired") {
		t.Fatalf("status after rotate: code=%d out=%q err=%q", code, out, stderr)
	}

	// Running rotate again reports no rotation is owed.
	term = client(t, env, "rotate")
	term.Expect("Passphrase: $")
	term.Type(pass + "\r")
	term.Expect("No rotation is owed")
	if status := term.Wait(); status != 0 {
		t.Fatalf("second rotate: status %d, output %q", status, term.Output())
	}
}

// `status` warns while the GoCardless sandbox is on, and says nothing of it otherwise.
func TestStatusWarnsWhileTheGoCardlessSandboxIsOn(t *testing.T) {
	t.Parallel()
	base := []string{
		"LNB_TEST_DATA=" + t.TempDir(),
		"LNB_TEST_IDENTITY=" + t.TempDir(),
		"LNB_TEST_CONTROL_DIR=" + t.TempDir(),
		"LNB_PROFILE=caddy",
		"LNB_PHONE_HOST=bridge.example.com",
		"LNB_ADMIN_HOST=bridge-admin.example.com",
	}
	for _, c := range []struct {
		env  []string
		warn bool
	}{
		{nil, false},
		{[]string{"LNB_GOCARDLESS_SANDBOX=0"}, false},
		{[]string{"LNB_GOCARDLESS_SANDBOX=1"}, true},
	} {
		code, out, stderr := runLocal(t, append(append([]string{}, base...), c.env...), "status")
		if code != 0 || strings.Contains(out, "GoCardless sandbox: on") != c.warn {
			t.Errorf("%v: code=%d out=%q err=%q", c.env, code, out, stderr)
		}
	}
}

// In cloudflare, `status` warns until the owner confirms Access; once confirmed, and in other
// profiles, it doesn't.
func TestStatusWarnsUntilAccessIsConfirmed(t *testing.T) {
	t.Parallel()
	base := []string{
		"LNB_TEST_DATA=" + t.TempDir(),
		"LNB_TEST_IDENTITY=" + t.TempDir(),
		"LNB_TEST_CONTROL_DIR=" + t.TempDir(),
		"LNB_PHONE_HOST=bridge.example.com",
		"LNB_ADMIN_HOST=bridge-admin.example.com",
	}
	for _, c := range []struct {
		env  []string
		warn bool
	}{
		{[]string{"LNB_PROFILE=cloudflare"}, true},
		{[]string{"LNB_PROFILE=cloudflare", "LNB_ACCESS_CONFIRMED=0"}, true},
		{[]string{"LNB_PROFILE=cloudflare", "LNB_ACCESS_CONFIRMED=1"}, false},
		{[]string{"LNB_PROFILE=caddy"}, false},
	} {
		code, out, stderr := runLocal(t, append(append([]string{}, base...), c.env...), "status")
		if code != 0 || strings.Contains(out, "Cloudflare Access: not confirmed") != c.warn ||
			(c.warn && !strings.Contains(out, "bridge-admin.example.com")) {
			t.Errorf("%v: code=%d out=%q err=%q", c.env, code, out, stderr)
		}
	}
}
