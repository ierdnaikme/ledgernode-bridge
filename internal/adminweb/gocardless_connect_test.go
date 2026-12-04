package adminweb

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/ebfake"
	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gcfake"
	"github.com/ierdnaikme/ledgernode-bridge/internal/limits"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/providers"
)

var gcLinkRE = regexp.MustCompile(`href="(https://bank\.example\.net/gc/req-\d+)"`)

// gcServer is a signed-in admin page with GoCardless secrets stored and a fake that lists one bank.
func gcServer(t *testing.T) (*Server, *admin, *gcfake.Server, *fakeClock) {
	t.Helper()
	clk := newFakeClock()
	root := newTestVault(t, testPass)
	fake := gcfake.New(gcID, gcKey)
	t.Cleanup(fake.Close)
	fake.AddInstitution(&gcfake.Institution{ID: "EXAMPLE_GC_BANK", Name: "Example GC Bank", Countries: []string{"LU"},
		Accounts: []*gcfake.Account{
			{ID: "gc-acc-1", Name: "Everyday", Currency: "EUR", IBAN: "XX0000000000000000000011"},
			{ID: "gc-acc-2", Name: "Savings", Currency: "EUR", IBAN: "XX0000000000000000000012"},
		}})
	installGoCardless(t, root, fake)
	srv, _, _ := newTestServerWith(t, root, clk, limits.New(clk.Now), Config{Providers: providers.Config{GoCardlessAPI: fake.URL()}})
	return srv, signIn(t, srv.Handler(front.AdminPort), testPass), fake, clk
}

// startGC starts connecting the bank through GoCardless and returns the state in its redirect.
func startGC(t *testing.T, a *admin, fake *gcfake.Server, form url.Values) string {
	t.Helper()
	if form == nil {
		form = url.Values{"provider": {"gocardless"}, "country": {"LU"}, "institution_id": {"EXAMPLE_GC_BANK"}}
	}
	before := len(fake.Redirects())
	if body := a.post("/ui/banks/connect", form).Body.String(); !gcLinkRE.MatchString(body) {
		t.Fatalf("start: %q", body)
	}
	redirects := fake.Redirects()
	if len(redirects) != before+1 {
		t.Fatal("no requisition reached the fake")
	}
	state, ok := strings.CutPrefix(redirects[len(redirects)-1], "https://bridge.example.com/gc/callback/")
	if !ok {
		t.Fatalf("redirect %q", redirects[len(redirects)-1])
	}
	return state
}

func gcConnections(t *testing.T, srv *Server) int {
	t.Helper()
	ctx := context.Background()
	v, err := openTestVault(t, srv.root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = v.Close() }()
	var n int
	if err := v.DB().QueryRowContext(ctx, `SELECT count(*) FROM bank_connections WHERE provider = 'gocardless' AND disconnected_at IS NULL`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestConnectingThroughGoCardless(t *testing.T) {
	srv, a, fake, clk := gcServer(t)
	// Only GoCardless is set up, so the page uses it without asking.
	body := a.get("/ui/banks/connect?country=LU").Body.String()
	if !strings.Contains(body, `<select id="bank-name" name="institution_id"`) || !strings.Contains(body, `<option value="EXAMPLE_GC_BANK">Example GC Bank</option>`) {
		t.Fatalf("catalog: %q", body)
	}
	state := startGC(t, a, fake, nil)

	// The idle clock stops for the link's 20 minutes: 19 idle minutes later, past the 15 an idle
	// session gets, it is open (and the link still valid).
	clk.Advance(19 * time.Minute)
	if rec := a.get("/ui/banks"); rec.Code != 200 {
		t.Fatalf("the session closed while the GoCardless link was valid: %d", rec.Code)
	}

	// An unknown state does nothing (control: the right one connects).
	callback(t, srv, link.Callback{Provider: link.CallbackGoCardless, State: strings.Repeat("B", 43)})
	callback(t, srv, link.Callback{Provider: link.CallbackEnableBanking, State: state})
	srv.completions.Wait()
	if fake.Count("GET /api/v2/requisitions/") != 0 || gcConnections(t, srv) != 0 {
		t.Fatal("an unknown state, or the state under the other provider, reached GoCardless")
	}
	fake.Link(state)
	callback(t, srv, link.Callback{Provider: link.CallbackGoCardless, State: state})
	srv.completions.Wait()
	if gcConnections(t, srv) != 1 {
		t.Fatalf("connections: %d; %v", gcConnections(t, srv), fake.Requests())
	}
	body = a.get("/ui/banks").Body.String()
	if !strings.Contains(body, "Connected Example GC Bank: 2 accounts shared.") || !strings.Contains(body, "LU · GoCardless") ||
		!strings.Contains(body, `name="institution_id" value="EXAMPLE_GC_BANK"`) {
		t.Fatalf("banks page: %q", body)
	}

	// Renewing through GoCardless keeps the connection.
	id := connectionIDRE.FindStringSubmatch(body)[1]
	state2 := startGC(t, a, fake, url.Values{"provider": {"gocardless"}, "country": {"LU"}, "institution_id": {"EXAMPLE_GC_BANK"}, "connection_id": {id}})
	fake.Link(state2)
	callback(t, srv, link.Callback{Provider: link.CallbackGoCardless, State: state2})
	srv.completions.Wait()
	if gcConnections(t, srv) != 1 || !strings.Contains(a.get("/ui/banks").Body.String(), "Renewed Example GC Bank") {
		t.Fatal("renewal")
	}
}

// A person who leaves the bank's login comes back to a requisition GoCardless never linked: the page
// says the login was not finished, as for Enable Banking, rather than pointing at the log.
func TestAnAbortedGoCardlessLoginSaysSo(t *testing.T) {
	srv, a, fake, _ := gcServer(t)
	state := startGC(t, a, fake, nil)
	callback(t, srv, link.Callback{Provider: link.CallbackGoCardless, State: state})
	srv.completions.Wait()
	if fake.Count("GET /api/v2/requisitions/") != 1 {
		t.Fatal("control: the requisition was not read")
	}
	body := a.get("/ui/banks").Body.String()
	if gcConnections(t, srv) != 0 || !strings.Contains(body, "without finishing the login") || strings.Contains(body, "Its log says why") {
		t.Fatalf("banks page: %q", body)
	}
}

func TestASlowGoCardlessCompletionMakesOneConnection(t *testing.T) {
	srv, a, fake, _ := gcServer(t)
	state := startGC(t, a, fake, nil)
	fake.Link(state)
	release := fake.HoldRequisitions()
	cb := link.Callback{Provider: link.CallbackGoCardless, State: state}
	callback(t, srv, cb)
	for fake.Count("GET /api/v2/requisitions/") == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	callback(t, srv, cb) // the person taps again while GoCardless is slow
	release()
	srv.completions.Wait()
	if n := gcConnections(t, srv); n != 1 {
		t.Fatalf("%d connections, want 1", n)
	}
	if n := fake.Count("GET /api/v2/requisitions/"); n != 1 {
		t.Fatalf("%d requisition reads, want 1", n)
	}
}

func TestBothProvidersOfferAChoice(t *testing.T) {
	// Control: one provider set up, the page doesn't ask.
	_, one, _, _ := gcServer(t)
	if body := one.get("/ui/banks/connect").Body.String(); strings.Contains(body, `<select id="provider"`) {
		t.Fatal("one provider set up, but the page asks which")
	}

	clk := newFakeClock()
	root := newTestVault(t, testPass)
	gc := gcfake.New(gcID, gcKey)
	t.Cleanup(gc.Close)
	installGoCardless(t, root, gc)
	ebf := ebfake.New()
	t.Cleanup(ebf.Close)
	srv, _, _ := newTestServerWith(t, root, clk, limits.New(clk.Now),
		Config{Providers: providers.Config{GoCardlessAPI: gc.URL(), EnableBankingAPI: ebf.URL(), EnableBankingKeyBits: 2048}})
	a := signIn(t, srv.Handler(front.AdminPort), testPass)
	setUpEnableBanking(t, a, ebf)
	body := a.get("/ui/banks/connect").Body.String()
	if !strings.Contains(body, `<option value="enable_banking">Enable Banking</option>`) || !strings.Contains(body, `<option value="gocardless">GoCardless</option>`) {
		t.Fatalf("both set up: %q", body)
	}
	if body := a.get("/ui/banks/connect?provider=gocardless").Body.String(); !strings.Contains(body, `<option value="gocardless" selected>`) {
		t.Fatalf("GoCardless chosen: %q", body)
	}
}

// LNB_GOCARDLESS_SANDBOX reaches GoCardless through the provider set: off, the sandbox country lists
// nothing and its bank can't be started; on, the bank is listed and a start reaches the provider.
func TestTheGoCardlessSandboxFollowsTheSetting(t *testing.T) {
	for _, on := range []bool{false, true} {
		clk := newFakeClock()
		root := newTestVault(t, testPass)
		fake := gcfake.New(gcID, gcKey)
		t.Cleanup(fake.Close)
		fake.AddInstitution(&gcfake.Institution{ID: "SANDBOXFINANCE_SFIN0000", Name: "Sandbox Finance", Countries: []string{"XX"},
			Accounts: []*gcfake.Account{{ID: "gc-sbx-1", Name: "Main", Currency: "EUR", IBAN: "XX0000000000000000000021"}}})
		installGoCardless(t, root, fake)
		srv, _, _ := newTestServerWith(t, root, clk, limits.New(clk.Now),
			Config{Providers: providers.Config{GoCardlessAPI: fake.URL(), GoCardlessSandbox: on}})
		a := signIn(t, srv.Handler(front.AdminPort), testPass)

		listed := strings.Contains(a.get("/ui/banks/connect?country=XX").Body.String(),
			`<option value="SANDBOXFINANCE_SFIN0000">Sandbox Finance</option>`)
		before := len(fake.Redirects())
		a.post("/ui/banks/connect", url.Values{"provider": {"gocardless"}, "country": {"XX"},
			"institution_id": {"SANDBOXFINANCE_SFIN0000"}})
		started := len(fake.Redirects()) == before+1
		if listed != on || started != on {
			t.Errorf("sandbox %v: listed %v, started %v", on, listed, started)
		}
	}
}
