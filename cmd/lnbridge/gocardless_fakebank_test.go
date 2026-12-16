//go:build fakebank

package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/gcfake"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

// Invented secrets of the shape GoCardless issues.
const (
	testGCSecretID  = "0f3c1a52-7e44-4b0e-9d6a-5c2b8e1f4a77"     //nolint:gosec // invented for the fake
	testGCSecretKey = "k3Yx9-QmT7vR2pLw8ZnB4cJd6HsF1aGe0uIoP5yE" //nolint:gosec // invented for the fake
	wrongGCKey      = "wR0ng-K3y-wR0ng-K3y-wR0ng-K3y-wR0ng-K3y0" //nolint:gosec // invented for the fake
)

// storedGoCardlessID reads the stored secret ID, or "" when none is stored.
func storedGoCardlessID(t *testing.T, root vaultfs.Root, pass string) string {
	t.Helper()
	ctx := context.Background()
	s, err := vault.Open(ctx, root, vault.Passphrase([]byte(pass)), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	var id string
	_ = s.DB().QueryRowContext(ctx, `SELECT secret_id FROM gocardless_credentials WHERE id = 1`).Scan(&id)
	return id
}

// gocardlessCommand runs `lnbridge gocardless` as a person types it, and returns its status and
// what the terminal showed.
func gocardlessCommand(t *testing.T, env []string, pass, id, key string) (int, string) {
	t.Helper()
	term := client(t, env, "gocardless")
	term.Expect("Passphrase: $")
	term.Type(pass + "\r")
	term.Expect("GoCardless secret ID: $")
	term.Type(id + "\r")
	term.Expect("GoCardless secret key: $")
	term.Type(key + "\r")
	status := term.Wait()
	return status, term.Output()
}

func TestGoCardlessSecretsAreCheckedThenStoredFromATerminal(t *testing.T) {
	t.Parallel()
	fake := gcfake.New(testGCSecretID, testGCSecretKey)
	t.Cleanup(fake.Close)
	env, log := startServe(t, lightArgon2Env, "LNB_TEST_GC_API="+fake.URL())
	root := vaultfs.Root{Data: envValue(env, "LNB_TEST_DATA"), Identity: envValue(env, "LNB_TEST_IDENTITY")}
	pass := setupThroughTerminal(t, env)

	// A wrong key: GoCardless refuses it and nothing is stored.
	status, out := gocardlessCommand(t, env, pass, testGCSecretID, wrongGCKey)
	if status == 0 || !strings.Contains(out, "GoCardless refused these secrets. Nothing was stored.") {
		t.Fatalf("wrong key: status %d, %q", status, out)
	}
	if id := storedGoCardlessID(t, root, pass); id != "" {
		t.Fatal("a refused secret pair was stored")
	}
	if fake.Count("POST /api/v2/token/new/") != 1 {
		t.Fatalf("requests: %v", fake.Requests())
	}

	// Control: the right pair is checked and stored.
	status, out2 := gocardlessCommand(t, env, pass, testGCSecretID, testGCSecretKey)
	if status != 0 || !strings.Contains(out2, "GoCardless accepted the secrets") {
		t.Fatalf("right key: status %d, %q", status, out2)
	}
	if id := storedGoCardlessID(t, root, pass); id != testGCSecretID {
		t.Fatalf("stored secret ID %q", id)
	}

	// The key is never echoed, and neither secret reaches Bridge's log (front's and the vault
	// process's both write there).
	for _, o := range []string{out, out2} {
		if strings.Contains(o, testGCSecretKey) || strings.Contains(o, wrongGCKey) {
			t.Fatalf("the terminal echoed the key: %q", o)
		}
	}
	for _, secret := range []string{testGCSecretID, testGCSecretKey, wrongGCKey} {
		if strings.Contains(log.String(), secret) {
			t.Fatalf("Bridge's log holds a secret: %q", log.String())
		}
	}
	if !strings.Contains(log.String(), "front: ready") {
		t.Fatal("control: the log was not captured")
	}
}
