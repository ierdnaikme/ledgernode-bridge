package adminweb

import (
	"context"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/ebfake"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
)

var connectionIDRE = regexp.MustCompile(`name="connection_id" value="([0-9a-f-]{36})"`)

// connect connects Example Bank from the page through the fake, start to callback.
func connect(t *testing.T, srv *Server, a *admin, fake *ebfake.Server, form url.Values) {
	t.Helper()
	before := len(fake.Authorizations())
	if form == nil {
		form = url.Values{"country": {"LU"}, "bank_name": {"Example Bank"}}
	}
	if body := a.post("/ui/banks/connect", form).Body.String(); !bankLinkRE.MatchString(body) {
		t.Fatalf("start: %q", body)
	}
	state := fake.Authorizations()[before].State
	code, _ := fake.Approve(state)
	callback(t, srv, link.Callback{Provider: link.CallbackEnableBanking, State: state, Code: code})
	srv.completions.Wait()
}

// accountKeys reads each stored account's source key and the connection's provider session.
func accountKeys(t *testing.T, srv *Server) (keys []string, session string) {
	t.Helper()
	ctx := context.Background()
	v, err := vault.Open(ctx, srv.root, vault.Passphrase([]byte(testPass)), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = v.Close() }()
	rows, err := v.DB().QueryContext(ctx, `SELECT a.source_account_key, c.eb_session_id FROM bank_accounts a
        JOIN bank_connections c ON c.id = a.connection_id ORDER BY a.eb_account_uid`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var k []byte
		if err := rows.Scan(&k, &session); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, hex.EncodeToString(k))
	}
	return keys, session
}

func TestBanksPageListsTheConnectionAndRenewKeepsItsAccounts(t *testing.T) {
	srv, a, fake, _ := exampleBankServer(t)
	connect(t, srv, a, fake, nil)
	body := a.get("/ui/banks").Body.String()
	for _, want := range []string{"<h2>Example Bank</h2>", "Everyday", "Savings", "Consent ends", "Connected", "Renew", "Disconnect…"} {
		if !strings.Contains(body, want) {
			t.Errorf("banks page lacks %q", want)
		}
	}
	for _, never := range []string{"XX0000000000000000000001", "acc-1"} {
		if strings.Contains(body, never) {
			t.Errorf("banks page shows %q", never)
		}
	}
	before, session := accountKeys(t, srv)
	if len(before) != 2 || session != "session-1" {
		t.Fatalf("after connecting: %v %q", before, session)
	}
	m := connectionIDRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no renew form")
	}

	connect(t, srv, a, fake, url.Values{"country": {"LU"}, "bank_name": {"Example Bank"}, "connection_id": {m[1]}})
	after, session := accountKeys(t, srv)
	if session != "session-2" || strings.Join(after, ",") != strings.Join(before, ",") {
		t.Fatalf("after renewing: keys %v (were %v), session %q", after, before, session)
	}
	if connections(t, srv) != 1 {
		t.Fatal("renewing made a second connection")
	}
	if body := a.get("/ui/banks").Body.String(); !strings.Contains(body, "Renewed Example Bank") {
		t.Fatalf("after renewing: %q", body)
	}
}

func TestDisconnectRevokesAtTheProviderOrKeepsTheConnection(t *testing.T) {
	srv, a, fake, _ := exampleBankServer(t)
	connect(t, srv, a, fake, nil)
	id := connectionIDRE.FindStringSubmatch(a.get("/ui/banks").Body.String())[1]
	if body := a.get("/ui/banks/disconnect?connection_id=" + id).Body.String(); !strings.Contains(body, "disconnect every bank first") {
		t.Fatalf("confirmation: %q", body)
	}

	// The provider fails: the connection stays, and the page says so and offers to remove it anyway.
	fake.Fail("/sessions/", 500, `{"error":"INTERNAL"}`)
	body := a.post("/ui/banks/disconnect", url.Values{"connection_id": {id}}).Body.String()
	if !strings.Contains(body, "the connection stays") || !strings.Contains(body, `name="anyway" value="yes"`) {
		t.Fatalf("unconfirmed: %q", body)
	}
	if connections(t, srv) != 1 || !fake.Live("session-1") {
		t.Fatal("an unconfirmed revocation disconnected the connection")
	}

	// Control: the provider confirms, and the connection is disconnected.
	fake.Heal()
	body = a.post("/ui/banks/disconnect", url.Values{"connection_id": {id}}).Body.String()
	if !strings.Contains(body, "confirmed that its consent is revoked") || fake.Live("session-1") || connections(t, srv) != 0 {
		t.Fatalf("confirmed: live %v, %d connections, %q", fake.Live("session-1"), connections(t, srv), body)
	}
	if !strings.Contains(body, "consent revoked") {
		t.Fatalf("the disconnected list: %q", body)
	}
}

func TestRemoveAnywayAfterAFailedRevocation(t *testing.T) {
	srv, a, fake, _ := exampleBankServer(t)
	connect(t, srv, a, fake, nil)
	id := connectionIDRE.FindStringSubmatch(a.get("/ui/banks").Body.String())[1]
	fake.Fail("/sessions/", 500, `{"error":"INTERNAL"}`)
	body := a.post("/ui/banks/disconnect", url.Values{"connection_id": {id}, "anyway": {"yes"}}).Body.String()
	if !strings.Contains(body, "may still be live: revoke it at the bank") || connections(t, srv) != 0 {
		t.Fatalf("anyway: %q", body)
	}
}

func TestAOneDayConsentShowsItsEndAndAsksForARenewal(t *testing.T) {
	srv, a, fake, _ := bankServer(t)
	fake.AddBank(ebfake.Bank{Name: "Short Consent Bank", Country: "LU", ConsentSeconds: 86400, Accounts: exampleAccounts})
	connect(t, srv, a, fake, url.Values{"country": {"LU"}, "bank_name": {"Short Consent Bank"}})
	body := a.get("/ui/banks").Body.String()
	if !strings.Contains(body, "Needs attention") || !strings.Contains(body, "Renew it before then") ||
		!strings.Contains(body, "Consent ends</dt><dd>2026-12-04 12:00 UTC") {
		t.Fatalf("one-day consent: %q", body)
	}
}
