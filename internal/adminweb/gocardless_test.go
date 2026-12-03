package adminweb

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gcfake"
	"github.com/ierdnaikme/ledgernode-bridge/internal/limits"
	"github.com/ierdnaikme/ledgernode-bridge/internal/providers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

const (
	gcID  = "0f3c1a52-7e44-4b0e-9d6a-5c2b8e1f4a77"     //nolint:gosec // invented for the fake
	gcKey = "k3Yx9-QmT7vR2pLw8ZnB4cJd6HsF1aGe0uIoP5yE" //nolint:gosec // invented for the fake
)

// installGoCardless stores the secrets as `lnbridge gocardless` does.
func installGoCardless(t *testing.T, root vaultfs.Root, fake *gcfake.Server) {
	t.Helper()
	ctx := context.Background()
	v, err := vault.Open(ctx, root, vault.Passphrase([]byte(testPass)), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = v.Close() }()
	set, err := providers.New(v.DB().DB, providers.Config{GoCardlessAPI: fake.URL()})
	if err != nil {
		t.Fatal(err)
	}
	defer set.Close()
	if _, err := set.GoCardless.InstallCredentials(ctx, gcID, gcKey); err != nil {
		t.Fatal(err)
	}
}

func TestGoCardlessPageTakesNoSecrets(t *testing.T) {
	clk := newFakeClock()
	root := newTestVault(t, testPass)
	fake := gcfake.New(gcID, gcKey)
	t.Cleanup(fake.Close)
	srv, _, _ := newTestServerWith(t, root, clk, limits.New(clk.Now), Config{Providers: providers.Config{GoCardlessAPI: fake.URL()}})
	a := signIn(t, srv.Handler(front.AdminPort), testPass)

	body := a.get("/ui/gc").Body.String()
	if !strings.Contains(body, "No secrets stored") || !strings.Contains(body, "lnbridge gocardless") {
		t.Fatalf("no secrets: %q", body)
	}
	installGoCardless(t, root, fake)
	body = a.get("/ui/gc").Body.String()
	if !strings.Contains(body, "Secrets stored") || !strings.Contains(body, gcID) || strings.Contains(body, gcKey) {
		t.Fatalf("secrets stored: %q", body)
	}
	for _, page := range []string{body, a.get("/ui/gc/destroy").Body.String()} {
		if strings.Count(page, "<input") != strings.Count(page, `<input type="hidden" name="csrf_token"`) {
			t.Fatalf("a GoCardless page has a field besides the CSRF token: %q", page)
		}
	}
}

func TestGoCardlessCheckAndDestroy(t *testing.T) {
	clk := newFakeClock()
	root := newTestVault(t, testPass)
	fake := gcfake.New(gcID, gcKey)
	t.Cleanup(fake.Close)
	installGoCardless(t, root, fake)
	srv, _, _ := newTestServerWith(t, root, clk, limits.New(clk.Now), Config{Providers: providers.Config{GoCardlessAPI: fake.URL()}})
	a := signIn(t, srv.Handler(front.AdminPort), testPass)

	body := a.post("/ui/gc/check", nil).Body.String()
	if !strings.Contains(body, "GoCardless accepts the secrets.") || !strings.Contains(body, "2026-12-03 12:00 UTC: accepted") {
		t.Fatalf("check: %q", body)
	}
	fake.Fail("/api/v2/token/new/", 401, `{"summary":"Authentication failed","status_code":401}`)
	clk.Advance(10 * time.Minute)
	body = a.post("/ui/gc/check", nil).Body.String()
	if !strings.Contains(body, "GoCardless refused the stored secrets") || !strings.Contains(body, "12:10 UTC: <span class=\"pill neg\">refused") {
		t.Fatalf("refused check: %q", body)
	}

	body = a.post("/ui/gc/destroy", nil).Body.String()
	if !strings.Contains(body, "deleted from the vault") || !strings.Contains(body, "No secrets stored") ||
		!strings.Contains(body, "docker exec -it bridge lnbridge gocardless") {
		t.Fatalf("destroy: %q", body)
	}
	ctx := context.Background()
	v, err := vault.Open(ctx, root, vault.Passphrase([]byte(testPass)), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = v.Close() }()
	var n int
	if err := v.DB().QueryRowContext(ctx, `SELECT count(*) FROM gocardless_credentials`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("secrets rows after destroy: %d %v", n, err)
	}
}
