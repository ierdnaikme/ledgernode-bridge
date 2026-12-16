//go:build fakebank

package adminweb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/limits"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

// phoneIn reports whether front would serve the phone's token now.
func phoneIn(t *testing.T, root vaultfs.Root, token string) bool {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/outbox", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	_, ok := front.NewAuth(root, nil).Phone(req)
	return ok
}

func epochOf(t *testing.T, root vaultfs.Root) uint64 {
	t.Helper()
	g, _, err := gate.Current(root)
	if err != nil {
		t.Fatal(err)
	}
	return g.Epoch
}

func TestPhonePageShowsThePairingAndHowToPair(t *testing.T) {
	clk := newFakeClock()
	root := newTestVault(t, testPass)
	srv, _, _ := newTestServer(t, root, clk, limits.New(clk.Now))
	a := signIn(t, srv.Handler(front.AdminPort), testPass)
	body := a.get("/ui/phone").Body.String()
	if !strings.Contains(body, "No phone is paired") || !strings.Contains(body, "lnbridge pair") || strings.Contains(body, "/ui/phone/revoke") {
		t.Fatalf("no phone: %q", body)
	}

	phone := pairTestPhone(t, root, testPass)
	body = a.get("/ui/phone").Body.String()
	for _, want := range []string{"Paired", phone.RecipientID.String(), phone.SlotID.String(), "1970-01-01 00:00 UTC", "lnbridge pair", `href="/ui/phone/revoke"`} {
		if !strings.Contains(body, want) {
			t.Errorf("paired: lacks %q", want)
		}
	}
	for _, never := range []string{phone.Token, "/v1/pair", "<img"} {
		if strings.Contains(body, never) {
			t.Errorf("the phone page shows %q", never)
		}
	}
	confirm := a.get("/ui/phone/revoke").Body.String()
	if !strings.Contains(confirm, `name="recipient_id" value="`+phone.RecipientID.String()+`"`) {
		t.Fatalf("confirmation: %q", confirm)
	}
}

func TestRevokeFromThePageShutsThePhoneOutAndRotates(t *testing.T) {
	clk := newFakeClock()
	root := newTestVault(t, testPass)
	phone := pairTestPhone(t, root, testPass)
	srv, _, _ := newTestServer(t, root, clk, limits.New(clk.Now))
	a := signIn(t, srv.Handler(front.AdminPort), testPass)
	if !phoneIn(t, root, phone.Token) {
		t.Fatal("control: the paired phone is refused before the revoke")
	}
	before := epochOf(t, root)

	// A confirmation for another pairing revokes nothing.
	rec := a.post("/ui/phone/revoke", url.Values{"recipient_id": {"00000000-0000-4000-8000-000000000000"}})
	if rec.Code != http.StatusConflict || !phoneIn(t, root, phone.Token) {
		t.Fatalf("stale confirmation: %d, phone in %v", rec.Code, phoneIn(t, root, phone.Token))
	}

	rec = a.post("/ui/phone/revoke", url.Values{"recipient_id": {phone.RecipientID.String()}})
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "new root key") || strings.Contains(body, "owed") {
		t.Fatalf("revoke: %d %q", rec.Code, body)
	}
	if phoneIn(t, root, phone.Token) {
		t.Fatal("the revoked phone's token is still served")
	}
	if owed, err := vault.RotationOwedOnDisk(root); err != nil || owed {
		t.Fatalf("rotation owed after the revoke: %v %v", owed, err)
	}
	if after := epochOf(t, root); after != before+1 {
		t.Fatalf("epoch %d after the revoke, want %d", after, before+1)
	}
	if !strings.Contains(body, "No phone is paired") {
		t.Fatalf("the page still shows a phone: %q", body)
	}
}

func TestRevokeWhenTheRotationCantFinishSaysItIsOwed(t *testing.T) {
	clk := newFakeClock()
	root := newTestVault(t, testPass)
	phone := pairTestPhone(t, root, testPass)
	srv, _, _ := newTestServer(t, root, clk, limits.New(clk.Now))
	a := signIn(t, srv.Handler(front.AdminPort), testPass)

	vault.NoRoomForTests(true)
	t.Cleanup(func() { vault.NoRoomForTests(false) })
	rec := a.post("/ui/phone/revoke", url.Values{"recipient_id": {phone.RecipientID.String()}})
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "new root key is owed") || !strings.Contains(body, "lnbridge rotate") {
		t.Fatalf("revoke without room: %d %q", rec.Code, body)
	}
	if phoneIn(t, root, phone.Token) {
		t.Fatal("the revoked phone's token is still served")
	}
	if owed, err := vault.RotationOwedOnDisk(root); err != nil || !owed {
		t.Fatalf("rotation owed %v (%v), want owed", owed, err)
	}

	// The phone page says it is owed. With room again, the next open (the settings page opens the
	// vault) finishes it.
	if body := a.get("/ui/phone").Body.String(); !strings.Contains(body, "A rotation is owed") {
		t.Fatalf("phone page after an owed rotation: %q", body)
	}
	vault.NoRoomForTests(false)
	if rec := a.get("/ui/settings"); rec.Code != http.StatusOK {
		t.Fatalf("settings page: %d", rec.Code)
	}
	if owed, err := vault.RotationOwedOnDisk(root); err != nil || owed {
		t.Fatalf("the next open left the rotation owed: %v %v", owed, err)
	}
}
