package adminweb

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
	"github.com/ierdnaikme/ledgernode-bridge/internal/ebfake"
	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/limits"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/providers"
)

var bankLinkRE = regexp.MustCompile(`href="(https://bank\.example\.net/login/\d+)"`)

// setUpEnableBanking makes the key from the page, registers its public half with the fake and types
// the application id, as the owner does.
func setUpEnableBanking(t *testing.T, a *admin, fake *ebfake.Server) {
	t.Helper()
	body := a.post("/ui/eb/key", nil).Body.String()
	pub := publicKeyRE.FindString(strings.ReplaceAll(body, "&#43;", "+"))
	if pub == "" {
		t.Fatalf("no public key: %q", body)
	}
	if err := fake.Register("app-1", pub, "https://bridge.example.com/eb/callback"); err != nil {
		t.Fatal(err)
	}
	if body := a.post("/ui/eb/app", url.Values{"application_id": {"app-1"}}).Body.String(); !strings.Contains(body, "accepted") {
		t.Fatalf("application id: %q", body)
	}
}

// bankServer is a signed-in admin page with Enable Banking set up against a fake that lists one bank.
func bankServer(t *testing.T) (*Server, *admin, *ebfake.Server, *fakeClock) {
	t.Helper()
	clk := newFakeClock()
	root := newTestVault(t, testPass)
	fake := ebfake.New()
	t.Cleanup(fake.Close)
	fake.AddBank(ebfake.Bank{Name: "Example Bank", Country: "LU"})
	srv, _, _ := newTestServerWith(t, root, clk, limits.New(clk.Now), Config{Providers: providers.Config{EnableBankingAPI: fake.URL(), EnableBankingKeyBits: 2048}})
	a := signIn(t, srv.Handler(front.AdminPort), testPass)
	setUpEnableBanking(t, a, fake)
	return srv, a, fake, clk
}

func TestConnectingABankHoldsAOneUseState(t *testing.T) {
	srv, a, fake, clk := bankServer(t)
	if body := a.get("/ui/banks/connect?country=lu").Body.String(); !strings.Contains(body, `<option value="Example Bank">Example Bank</option>`) {
		t.Fatalf("catalog: %q", body)
	}
	body := a.post("/ui/banks/connect", url.Values{"country": {"LU"}, "bank_name": {"Example Bank"}}).Body.String()
	m := bankLinkRE.FindStringSubmatch(body)
	auths := fake.Authorizations()
	if m == nil || len(auths) != 1 || auths[0].RedirectURL != "https://bridge.example.com/eb/callback" || auths[0].Bank != "Example Bank" {
		t.Fatalf("start: %v %+v %q", m, auths, body)
	}
	if strings.Contains(body, auths[0].State) {
		t.Fatal("the page shows the state")
	}
	digest, ok := eb.StateDigest(auths[0].State)
	if !ok {
		t.Fatal("the fake got a state Bridge can't read")
	}
	if _, ok := srv.links.take(link.CallbackGoCardless, digest, clk.Now()); ok {
		t.Fatal("another provider's callback took the state")
	}
	if _, ok := srv.links.take(link.CallbackEnableBanking, [32]byte{1}, clk.Now()); ok {
		t.Fatal("an unknown state was taken")
	}
	sess, ok := srv.links.take(link.CallbackEnableBanking, digest, clk.Now())
	if !ok || sess == nil || sess.CSRFToken != a.csrf {
		t.Fatal("control: the right state wasn't held by the session that started it")
	}
	if _, ok := srv.links.take(link.CallbackEnableBanking, digest, clk.Now()); ok {
		t.Fatal("a state was taken twice")
	}
}

func TestAStartedBankLinkKeepsTheSessionOpenPastItsIdleTime(t *testing.T) {
	srv, a, _, clk := bankServer(t)
	idleOnly := signIn(t, srv.Handler(front.AdminPort), testPass) // control: a session without a link
	if rec := a.post("/ui/banks/connect", url.Values{"country": {"LU"}, "bank_name": {"Example Bank"}}); !bankLinkRE.MatchString(rec.Body.String()) {
		t.Fatalf("start: %q", rec.Body.String())
	}
	clk.Advance(20 * time.Minute) // past the 15 idle minutes, inside the link's 10 plus 15
	if rec := a.get("/ui/banks/connect"); rec.Code != 200 {
		t.Fatalf("the session with a valid link closed after 20 idle minutes: %d", rec.Code)
	}
	if rec := idleOnly.get("/ui/banks/connect"); rec.Code != 303 {
		t.Fatalf("control: a session without a link stayed open after 20 idle minutes: %d", rec.Code)
	}
	// The pause ends with the link: 15 idle minutes after that, the session closes.
	clk.Advance(16 * time.Minute)
	if rec := a.get("/ui/banks/connect"); rec.Code != 303 {
		t.Fatalf("the session outlived its link by more than its idle time: %d", rec.Code)
	}
}
