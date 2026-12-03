//go:build fakebank

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/phonetest"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/ptytest"
	"github.com/ierdnaikme/ledgernode-bridge/internal/specvec"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

const pairPassphrase = "correct horse battery staple"

// newInstallation sets up a vault with no phone, closed.
func newInstallation(t *testing.T) vaultfs.Root {
	t.Helper()
	lightArgon2.Do(vault.LightArgon2ForTests)
	d := t.TempDir()
	root := vaultfs.Root{Data: filepath.Join(d, "data"), Identity: filepath.Join(d, "identity")}
	if _, err := vault.Setup(context.Background(), root, []byte(pairPassphrase), time.Now()); err != nil {
		t.Fatal(err)
	}
	return root
}

// qrLine is the text under the QR.
var qrLine = regexp.MustCompile(`\n(\{"bridge_key"[^\r\n]*\})\r?\n`)

// startPair runs `lnbridge pair` up to the QR and returns the terminal and the text under the QR.
func startPair(t *testing.T, env []string, replace string, args ...string) (*ptytest.Terminal, string) {
	t.Helper()
	term := client(t, env, append([]string{"pair"}, args...)...)
	term.Expect("Passphrase: $")
	term.Type(pairPassphrase + "\r")
	if replace != "" {
		term.Expect(`\[y/N\] $`)
		term.Type(replace + "\r")
	}
	term.Expect("Ctrl-C stops")
	m := qrLine.FindStringSubmatch(term.Output())
	if m == nil {
		t.Fatalf("no QR text: %q", term.Output())
	}
	return term, m[1]
}

// postPair sends a pairing request as the phone does: no token.
func postPair(t *testing.T, addr string, body []byte) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+addr+"/v1/pair/complete", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "bridge.example.com"
	req.Header.Set("X-Forwarded-For", "192.0.2.9")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// pairBy pairs a fake phone from the text `pair` printed, the way the phone reads pasted text.
func pairBy(t *testing.T, addr, text string) *phonetest.Phone {
	t.Helper()
	// A terminal may wrap the line when it is copied: the phone removes the white space.
	pasted := text[:40] + "\n" + text[40:90] + " \r\n" + text[90:]
	ph, err := phonetest.StartPairing(pasted)
	if err != nil {
		t.Fatalf("the phone can't read the text: %v", err)
	}
	status, answer := postPair(t, addr, ph.Body)
	if status != 200 {
		t.Fatalf("pair: %d %q", status, answer)
	}
	phone, err := ph.Finish(answer)
	if err != nil {
		t.Fatalf("the phone refuses the answer: %v", err)
	}
	return phone
}

// syncs runs one sync for a phone and returns the job's end state; a refused challenge returns 401.
func syncs(t *testing.T, addr string, phone *phonetest.Phone) (int, api.State) {
	t.Helper()
	c := &phoneClient{t: t, addr: addr, phone: phone}
	status, answer := c.do("GET", "/v1/sync/challenge", nil)
	if status != 200 {
		return status, ""
	}
	body, err := phone.SyncBody(answer, "1.0.0 (1)", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	status, accepted := c.post(wire.NewUUID().String(), body)
	if status != 202 {
		t.Fatalf("sync: %d %q", status, accepted)
	}
	return 202, c.wait(jobOf(t, accepted), terminal).State
}

// The fake phone pairs by the printed text; refusals before it don't use the secret; the paired
// phone syncs with what the answer gave it; the route closes when pair ends.
func TestServePair(t *testing.T) {
	t.Parallel()
	root := newInstallation(t)
	env, log := startServe(t, "LNB_TEST_DATA="+root.Data, "LNB_TEST_IDENTITY="+root.Identity)
	addr := portAddr(t, log, "8787")
	if status, body := postPair(t, addr, []byte(`{}`)); status != 404 || !strings.Contains(string(body), "pairing_not_open") {
		t.Fatalf("before pair: %d %q", status, body)
	}
	epoch := currentEpoch(t, root)

	term, text := startPair(t, env, "")
	if strings.Contains(term.Output(), pairPassphrase) {
		t.Fatal("the passphrase was echoed")
	}
	// A phone that saw another QR, and a malformed request, are refused; the secret stays good.
	qr, err := specvec.ParseQR([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	qr.PairingSecret = specvec.B64(secret)
	wrong, err := phonetest.StartPairing(string(qr.Text()))
	if err != nil {
		t.Fatal(err)
	}
	if status, body := postPair(t, addr, wrong.Body); status != 401 || !strings.Contains(string(body), "pairing_refused") {
		t.Fatalf("wrong secret: %d %q", status, body)
	}
	if status, _ := postPair(t, addr, []byte(`{"confirmation_mac":"x"}`)); status != 400 {
		t.Fatalf("malformed: %d", status)
	}
	phone := pairBy(t, addr, text)
	term.Expect("The phone is paired")
	if status := term.Wait(); status != 0 {
		t.Fatalf("pair: %d %q", status, term.Output())
	}
	if phone.HighestEpoch != epoch+1 || currentEpoch(t, root) != epoch+1 {
		t.Fatalf("epoch %d before, answer %d, gate %d: want a new root", epoch, phone.HighestEpoch, currentEpoch(t, root))
	}
	if status, _ := postPair(t, addr, []byte(`{}`)); status != 404 {
		t.Fatalf("after pair: %d", status)
	}
	if status, state := syncs(t, addr, phone); status != 202 || state != api.NoChanges {
		t.Fatalf("the new phone's sync: %d %s", status, state)
	}
}

func currentEpoch(t *testing.T, root vaultfs.Root) uint64 {
	t.Helper()
	g, _, err := gate.Current(root)
	if err != nil {
		t.Fatal(err)
	}
	return g.Epoch
}

// A replaced phone works until the new one has passed; then only the new one does. Declining the
// question, a wrong passphrase and Ctrl-C change nothing and leave the route closed.
func TestServePairReplacesThePhone(t *testing.T) {
	t.Parallel()
	root := newInstallation(t)
	env, log := startServe(t, "LNB_TEST_DATA="+root.Data, "LNB_TEST_IDENTITY="+root.Identity)
	addr := portAddr(t, log, "8787")
	term, text := startPair(t, env, "")
	first := pairBy(t, addr, text)
	if term.Wait() != 0 {
		t.Fatal(term.Output())
	}

	// A wrong passphrase shows nothing.
	term = client(t, env, "pair")
	term.Expect("Passphrase: $")
	term.Type("not the passphrase at all\r")
	if status := term.Wait(); status != 1 || !strings.Contains(term.Output(), "opens nothing") || qrLine.MatchString(term.Output()) {
		t.Fatalf("wrong passphrase: %d %q", status, term.Output())
	}
	// No: nothing changes.
	term = client(t, env, "pair")
	term.Expect("Passphrase: $")
	term.Type(pairPassphrase + "\r")
	term.Expect(`\[y/N\] $`)
	term.Type("\r")
	if status := term.Wait(); status != 1 || !strings.Contains(term.Output(), "Nothing changed") {
		t.Fatalf("declined: %d %q", status, term.Output())
	}
	// Ctrl-C at the QR closes the route.
	term, _ = startPair(t, env, "y", "-r", "plain")
	term.Type("\x03")
	if status := term.Wait(); status != 130 {
		t.Fatalf("Ctrl-C: %d", status)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		status, _ := postPair(t, addr, []byte(`{}`))
		if status == 404 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the route stays open after Ctrl-C: %d", status)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if status, _ := syncs(t, addr, first); status != 202 {
		t.Fatalf("the first phone after the declined and stopped pairings: %d", status)
	}

	// The replacement: the first phone keeps working while the QR waits.
	term, text = startPair(t, env, "y", "-r", "color")
	if !strings.Contains(term.Output(), "\x1b[38;5;16;48;5;231m") {
		t.Fatal("-r color drew no colours")
	}
	if status, state := syncs(t, addr, first); status != 202 || state != api.NoChanges {
		t.Fatalf("the first phone while the QR waits: %d %s", status, state)
	}
	second := pairBy(t, addr, text)
	term.Expect("the phone it replaces is shut out")
	if term.Wait() != 0 {
		t.Fatal(term.Output())
	}
	if status, _ := syncs(t, addr, first); status != 401 {
		t.Fatalf("the replaced phone: %d", status)
	}
	if status, state := syncs(t, addr, second); status != 202 || state != api.NoChanges {
		t.Fatalf("the new phone: %d %s", status, state)
	}
}
