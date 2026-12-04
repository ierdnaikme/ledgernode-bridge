package adminweb

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/ebfake"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
)

var exampleAccounts = []*ebfake.Account{
	{UID: "acc-1", Name: "Everyday", Currency: "EUR", IBAN: "XX0000000000000000000001"},
	{UID: "acc-2", Name: "Savings", Currency: "EUR", IBAN: "XX0000000000000000000002"},
}

// startBank starts connecting Example Bank from the page and returns the state the fake received.
func startBank(t *testing.T, a *admin, fake *ebfake.Server) string {
	t.Helper()
	before := len(fake.Authorizations())
	if body := a.post("/ui/banks/connect", url.Values{"country": {"LU"}, "bank_name": {"Example Bank"}}).Body.String(); !bankLinkRE.MatchString(body) {
		t.Fatalf("start: %q", body)
	}
	auths := fake.Authorizations()
	if len(auths) != before+1 {
		t.Fatal("no authorization reached the fake")
	}
	return auths[len(auths)-1].State
}

func callback(t *testing.T, srv *Server, cb link.Callback) {
	t.Helper()
	body, err := cb.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if ack := srv.HandleCallback(link.Message{Kind: link.KindBankCallback, Body: body}); ack.Kind != link.KindBankCallback || len(ack.Body) != 0 {
		t.Fatalf("answer: %+v", ack)
	}
}

func connections(t *testing.T, srv *Server) int {
	t.Helper()
	ctx := context.Background()
	v, err := openTestVault(t, srv.root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = v.Close() }()
	var n int
	if err := v.DB().QueryRowContext(ctx, `SELECT count(*) FROM bank_connections WHERE disconnected_at IS NULL`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func exampleBankServer(t *testing.T) (*Server, *admin, *ebfake.Server, *fakeClock) {
	t.Helper()
	srv, a, fake, clk := bankServer(t)
	fake.AddBank(ebfake.Bank{Name: "Example Bank", Country: "LU", Accounts: exampleAccounts})
	return srv, a, fake, clk
}

func TestCallbackFinishesTheConnectionInTheBackground(t *testing.T) {
	srv, a, fake, clk := exampleBankServer(t)
	state := startBank(t, a, fake)
	code, _ := fake.Approve(state)

	// An unknown state does nothing; nothing reaches the provider.
	callback(t, srv, link.Callback{Provider: link.CallbackEnableBanking, State: strings.Repeat("A", 43), Code: code})
	callback(t, srv, link.Callback{Provider: link.CallbackEnableBanking, State: "not-a-state", Code: code})
	srv.completions.Wait()
	if fake.Count("POST /sessions") != 0 || connections(t, srv) != 0 {
		t.Fatal("an unknown state reached the provider")
	}

	// Control: the right one connects, and the banks page says so once.
	callback(t, srv, link.Callback{Provider: link.CallbackEnableBanking, State: state, Code: code})
	srv.completions.Wait()
	if fake.Count("POST /sessions") != 1 || connections(t, srv) != 1 {
		t.Fatalf("right state: %d exchanges, %d connections", fake.Count("POST /sessions"), connections(t, srv))
	}
	if body := a.get("/ui/banks").Body.String(); !strings.Contains(body, "Connected Example Bank: 2 accounts shared.") {
		t.Fatalf("banks page: %q", body)
	}
	if body := a.get("/ui/banks").Body.String(); strings.Contains(body, "Connected Example Bank") {
		t.Fatal("the note showed twice")
	}

	// The idle clock runs again once the bank is done: 16 idle minutes end the session.
	clk.Advance(16 * time.Minute)
	if rec := a.get("/ui/banks"); rec.Code != 303 {
		t.Fatalf("the session stayed open 16 idle minutes after the callback: %d", rec.Code)
	}
}

// Two banks started from one session: the first one's return leaves the idle clock stopped while
// the second's link is still out, since the owner may still be at that bank.
func TestACallbackKeepsTheIdleClockStoppedForAnotherLink(t *testing.T) {
	srv, a, fake, clk := exampleBankServer(t)
	first := startBank(t, a, fake)
	startBank(t, a, fake)
	code, _ := fake.Approve(first)
	callback(t, srv, link.Callback{Provider: link.CallbackEnableBanking, State: first, Code: code})
	srv.completions.Wait()
	if connections(t, srv) != 1 {
		t.Fatal("control: the first bank did not connect")
	}
	clk.Advance(16 * time.Minute)
	if rec := a.get("/ui/banks"); rec.Code != 200 {
		t.Fatalf("the session closed while another bank link was out: %d", rec.Code)
	}
}

func TestARepeatedCallbackDuringASlowFinishMakesOneConnection(t *testing.T) {
	srv, a, fake, _ := exampleBankServer(t)
	state := startBank(t, a, fake)
	code, _ := fake.Approve(state)
	release := fake.HoldSessions()
	cb := link.Callback{Provider: link.CallbackEnableBanking, State: state, Code: code}
	callback(t, srv, cb) // its completion waits at the provider
	for fake.Count("POST /sessions") == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	callback(t, srv, cb) // the person taps again
	if body := a.get("/ui/banks").Body.String(); !strings.Contains(body, "finishing a bank") {
		t.Fatalf("banks page during the finish: %q", body)
	}
	release()
	srv.completions.Wait()
	if n := fake.Count("POST /sessions"); n != 1 {
		t.Fatalf("%d code exchanges, want 1", n)
	}
	if n := connections(t, srv); n != 1 {
		t.Fatalf("%d connections, want 1", n)
	}
}

func TestACallbackWithoutACodeConnectsNothing(t *testing.T) {
	srv, a, fake, _ := exampleBankServer(t)
	state := startBank(t, a, fake)
	callback(t, srv, link.Callback{Provider: link.CallbackEnableBanking, State: state})
	srv.completions.Wait()
	if connections(t, srv) != 0 || fake.Count("POST /sessions") != 0 {
		t.Fatal("a callback without a code connected something")
	}
	if body := a.get("/ui/banks").Body.String(); !strings.Contains(body, "without finishing the login") {
		t.Fatalf("banks page: %q", body)
	}
}
