//go:build fakebank

package adminweb

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/control"
	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/limits"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

// pairTestPhone pairs a test phone into the vault at root.
func pairTestPhone(t *testing.T, root vaultfs.Root, pass string) vault.TestPhone {
	t.Helper()
	ctx := context.Background()
	s, err := vault.Open(ctx, root, vault.Passphrase([]byte(pass)), time.Now())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	p, err := vault.PairForTests(ctx, s)
	if err != nil {
		t.Fatalf("pair: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return p
}

func TestStatusPageFromAPairedVault(t *testing.T) {
	clk := newFakeClock()
	root := newTestVault(t, testPass)
	phone := pairTestPhone(t, root, testPass)

	// Front runs, and the phone API has seen nothing through the ingress since it started.
	dir := serveFrontStatus(t, control.FrontStatus{})
	srv, _, _ := newTestServerWith(t, root, clk, limits.New(clk.Now), Config{ControlDir: dir})
	a := signIn(t, srv.Handler(front.AdminPort), testPass)
	body := a.get("/ui/").Body.String()
	for _, want := range []string{"Paired", phone.RecipientID.String(), "may be down"} {
		if !strings.Contains(body, want) {
			t.Errorf("paired, quiet: lacks %q", want)
		}
	}

	// Control: a recent phone request says nothing about the ingress.
	recent := clk.Now().Add(-time.Hour)
	dir = serveFrontStatus(t, control.FrontStatus{Phone: &recent})
	srv, _, _ = newTestServerWith(t, root, clk, limits.New(clk.Now), Config{ControlDir: dir})
	a = signIn(t, srv.Handler(front.AdminPort), testPass)
	if body := a.get("/ui/").Body.String(); strings.Contains(body, "may be down") || !strings.Contains(body, "1 hour ago") {
		t.Errorf("paired, recent request: %q", body)
	}

	// Revoked from the terminal. Signing in opens the vault, which applies the marker and rotates: the
	// pairing is gone and the epoch moved on.
	if _, err := markers.RevokePhone(root); err != nil {
		t.Fatal(err)
	}
	srv, _, _ = newTestServerWith(t, root, clk, limits.New(clk.Now), Config{ControlDir: dir})
	a = signIn(t, srv.Handler(front.AdminPort), testPass)
	body = a.get("/ui/").Body.String()
	if !strings.Contains(body, "Not paired") || !strings.Contains(body, "epoch 2") || strings.Contains(body, phone.RecipientID.String()) ||
		!strings.Contains(body, "Rotation owed</dt><dd>No") {
		t.Errorf("revoked: %q", body)
	}
}
