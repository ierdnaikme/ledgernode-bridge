package adminweb

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/limits"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

// storedSettings opens the vault with the passphrase and reads the settings page's values.
func storedSettings(t *testing.T, root vaultfs.Root) adminSettings {
	t.Helper()
	ctx := context.Background()
	v, err := openTestVault(t, root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = v.Close() }()
	a, err := readAdminSettings(ctx, v.DB().DB)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestSettingsDefaultsAndBalancesOnInANewVault(t *testing.T) {
	clk := newFakeClock()
	root := newTestVault(t, testPass)
	srv, _, _ := newTestServer(t, root, clk, limits.New(clk.Now))
	a := signIn(t, srv.Handler(front.AdminPort), testPass)
	body := a.get("/ui/settings").Body.String()
	for _, want := range []string{`name="idle_minutes" type="number" inputmode="numeric" min="5" max="60" value="15"`,
		`name="total_minutes" type="number" inputmode="numeric" min="15" max="60" value="60"`,
		`name="initial_history_days" type="number" inputmode="numeric" min="1" max="730" value="90"`,
		`name="balances" checked`} {
		if !strings.Contains(body, want) {
			t.Errorf("settings page lacks %q", want)
		}
	}
	if got := storedSettings(t, root); got != defaultAdminSettings() {
		t.Fatalf("a new vault: %+v", got)
	}
}

func TestSettingsRefuseValuesOutOfBounds(t *testing.T) {
	clk := newFakeClock()
	root := newTestVault(t, testPass)
	srv, _, _ := newTestServer(t, root, clk, limits.New(clk.Now))
	a := signIn(t, srv.Handler(front.AdminPort), testPass)
	for _, c := range []struct{ idle, total, history string }{
		{"4", "60", "90"},     // idle below its floor
		{"30", "61", "90"},    // whole length above the hour
		{"15", "14", "90"},    // whole length below its floor
		{"40", "30", "90"},    // idle longer than the session
		{"ten", "60", "90"},   // not a number
		{"", "60", "90"},      // empty idle
		{"15", "60", "0"},     // history below its floor
		{"15", "60", "731"},   // history above its cap
		{"15", "60", "month"}, // history not a number
	} {
		rec := a.post("/ui/settings", url.Values{
			"idle_minutes":         {c.idle},
			"total_minutes":        {c.total},
			"initial_history_days": {c.history},
		})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `role="alert"`) {
			t.Errorf("idle %q total %q history %q: %d", c.idle, c.total, c.history, rec.Code)
		}
	}
	if got := storedSettings(t, root); got != defaultAdminSettings() {
		t.Fatalf("a refused value was stored: %+v", got)
	}
	// Control: values inside the bounds are stored, balances off with them.
	rec := a.post("/ui/settings", url.Values{"idle_minutes": {"5"}, "total_minutes": {"15"}, "initial_history_days": {"180"}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Saved.") {
		t.Fatalf("valid values: %d %q", rec.Code, rec.Body.String())
	}
	if got := storedSettings(t, root); got != (adminSettings{IdleMinutes: 5, TotalMinutes: 15, InitialHistoryDays: 180, Balances: false}) {
		t.Fatalf("stored: %+v", got)
	}
}

func TestChangedSessionLengthsApplyToTheNextSession(t *testing.T) {
	clk := newFakeClock()
	root := newTestVault(t, testPass)
	srv, _, _ := newTestServer(t, root, clk, limits.New(clk.Now))
	h := srv.Handler(front.AdminPort)
	first := signIn(t, h, testPass)
	if rec := first.post("/ui/settings", url.Values{"idle_minutes": {"5"}, "total_minutes": {"20"}, "initial_history_days": {"90"}, "balances": {"on"}}); rec.Code != http.StatusOK {
		t.Fatalf("save: %d", rec.Code)
	}
	// The session that changed them keeps its own lengths: 6 idle minutes don't end it.
	clk.Advance(6 * time.Minute)
	if rec := first.get("/ui/settings"); rec.Code != http.StatusOK {
		t.Fatalf("the first session ended after 6 idle minutes: %d", rec.Code)
	}

	// A new session gets them: its cookie lasts 20 minutes, and 5 idle minutes end it.
	formCookie, csrf, _ := getLoginForm(t, h, testHost, testClientIP)
	rec := postLogin(h, testHost, testOrigin, testClientIP, formCookie, csrf, testPass)
	cookie := findCookie(t, rec.Result().Cookies(), sessionCookieName)
	if cookie.MaxAge != 20*60 {
		t.Fatalf("session cookie Max-Age %d, want %d", cookie.MaxAge, 20*60)
	}
	second := &admin{t: t, h: h, cookie: cookie}
	clk.Advance(4 * time.Minute)
	if rec := second.get("/ui/"); rec.Code != http.StatusOK {
		t.Fatalf("after 4 idle minutes: %d", rec.Code)
	}
	clk.Advance(5 * time.Minute)
	if rec := second.get("/ui/"); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/ui/login" {
		t.Fatalf("after 5 idle minutes: %d %q, want the sign-in page", rec.Code, rec.Header().Get("Location"))
	}
}
