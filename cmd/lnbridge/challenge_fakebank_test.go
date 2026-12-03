//go:build fakebank

package main

import (
	"crypto/ed25519"
	"io"
	"net/http"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/gatetest"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// The phone reads its challenge through front from a vault process: the same signed bytes twice, and
// nothing once it is revoked.
func TestServeChallenge(t *testing.T) {
	t.Parallel()
	in := gatetest.New(t)
	_, log := startServe(t, "LNB_TEST_DATA="+in.Root.Data, "LNB_TEST_IDENTITY="+in.Root.Identity)
	addr := portAddr(t, log, "8787")
	read := func(token string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/v1/sync/challenge", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "bridge.example.com"
		req.Header.Set("X-Forwarded-For", "192.0.2.5")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	status, first := read(in.Token())
	if status != 200 {
		t.Fatalf("first read: %d %q", status, first)
	}
	if status, again := read(in.Token()); status != 200 || string(again) != string(first) {
		t.Fatalf("second read: %d, same bytes %v", status, string(again) == string(first))
	}
	// Signed with the bridge key the vault process keeps in /identity.
	key, err := vault.LoadBridgeKey(in.Root)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := wire.OpenSigned(key.Public().(ed25519.PublicKey), first, unlock.KindChallenge); err != nil {
		t.Fatalf("the challenge's signature: %v", err)
	}
	if status, _ := read(""); status != 401 {
		t.Fatalf("without a token: %d", status)
	}
	in.Revoke()
	if status, _ := read(in.Token()); status != 401 {
		t.Fatalf("revoked: %d", status)
	}
}
