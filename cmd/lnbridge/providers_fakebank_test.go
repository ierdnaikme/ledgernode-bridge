//go:build fakebank

package main

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/ebfake"
	"github.com/ierdnaikme/ledgernode-bridge/internal/phonetest"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/providers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// enableBankingInstallation sets up a vault with a paired phone, an Enable Banking application whose
// key was made in the vault and registered with the fake, and n connected banks of one account each:
// connection i has session S-i and account U-i, with a few rows. before runs in the open vault last.
func enableBankingInstallation(t *testing.T, fake *ebfake.Server, n int, before func(*vault.Session)) (vaultfs.Root, *phonetest.Phone) {
	t.Helper()
	lightArgon2.Do(vault.LightArgon2ForTests)
	d := t.TempDir()
	root := vaultfs.Root{Data: filepath.Join(d, "data"), Identity: filepath.Join(d, "identity")}
	ctx := context.Background()
	pass := []byte("correct horse battery staple")
	if _, err := vault.Setup(ctx, root, pass, time.Now()); err != nil {
		t.Fatal(err)
	}
	s, err := vault.Open(ctx, root, vault.Passphrase(pass), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tp, err := vault.PairForTests(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	set, err := providers.New(s.DB().DB, providers.Config{PhoneHost: "bridge.example.com", EnableBankingAPI: fake.URL(), EnableBankingKeyBits: 2048})
	if err != nil {
		t.Fatal(err)
	}
	key, err := set.EnableBanking.MakeKey(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := fake.Register("app-1", key.PublicKeyPEM, "https://bridge.example.com/eb/callback"); err != nil {
		t.Fatal(err)
	}
	if _, err := set.EnableBanking.SetApplicationID(ctx, "app-1"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	for i := 1; i <= n; i++ {
		conn, acc := wire.NewUUID(), wire.NewUUID()
		session, uid := fmt.Sprintf("S-%d", i), fmt.Sprintf("U-%d", i)
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO bank_connections(id, eb_session_id, aspsp_name, aspsp_country, valid_until, created_at, updated_at)
              VALUES (?, ?, 'Example Bank', 'LU', ?, ?, ?)`, []any{conn.Bytes(), session, now + 90*86400, now, now}},
			{`INSERT INTO bank_accounts(source_account_key, connection_id, eb_account_uid, name, currency, iban_masked,
              created_at, updated_at) VALUES (?, ?, ?, ?, 'EUR', 'XX00 **** 0001', ?, ?)`,
				[]any{acc.Bytes(), conn.Bytes(), uid, fmt.Sprintf("Account %d", i), now, now}},
		} {
			if _, err := s.DB().ExecContext(ctx, q.sql, q.args...); err != nil {
				t.Fatal(err)
			}
		}
		account := &ebfake.Account{UID: uid, Name: fmt.Sprintf("Account %d", i), Currency: "EUR", IBAN: fmt.Sprintf("XX%022d", i)}
		for j := range 3 {
			account.Rows = append(account.Rows, ebfake.Row{Reference: fmt.Sprintf("%s-%d", uid, j), Amount: fmt.Sprintf("%d.00", 10+j),
				Date: time.Now().AddDate(0, 0, -1-j).Format(time.DateOnly), Debit: true, Payee: "Example payee"})
		}
		fake.AddSession(session, time.Now().AddDate(0, 3, 0).Format(time.RFC3339), account)
	}
	if before != nil {
		before(s)
	}
	conn := s.ConnectorID()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	bk, err := vault.LoadBridgeKey(root)
	if err != nil {
		t.Fatal(err)
	}
	phone, err := phonetest.New(bk.Public().(ed25519.PublicKey), conn.String(), tp.RecipientID.String(), tp.SlotID.String(),
		tp.Credential, tp.Token, tp.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	return root, phone
}

// syncThroughEnableBanking runs one sync as the phone does and returns the job as the phone sees it.
func syncThroughEnableBanking(t *testing.T, fake *ebfake.Server, root vaultfs.Root, phone *phonetest.Phone) api.Status {
	t.Helper()
	_, log := startServe(t, "LNB_TEST_DATA="+root.Data, "LNB_TEST_IDENTITY="+root.Identity, "LNB_TEST_EB_API="+fake.URL())
	c := &phoneClient{t: t, addr: portAddr(t, log, "8787"), phone: phone}
	key, body := c.syncRequest()
	status, accepted := c.post(key, body)
	if status != 202 {
		t.Fatalf("sync: %d %q", status, accepted)
	}
	return c.wait(jobOf(t, accepted), terminal)
}

func TestProviderAnswersBecomeJobClasses(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name        string
		connections int
		fail        func(*ebfake.Server)
		before      func(*vault.Session)
		state       api.State
		class       api.Class
		contacts    int // transactions requests the fake sees, -1 for any
	}{
		{name: "consent ended", connections: 1, contacts: 1, state: api.Failed, class: api.BankAttentionRequired,
			fail: func(f *ebfake.Server) { f.Fail("/accounts/", 401, `{"error":"EXPIRED_SESSION"}`) }},
		{name: "session gone after a key replacement", connections: 1, contacts: 1, state: api.Failed, class: api.BankAttentionRequired,
			fail: func(f *ebfake.Server) { f.Fail("/accounts/", 404, `{"error":"ACCOUNT_DOES_NOT_EXIST"}`) }},
		{name: "key not accepted", connections: 1, contacts: 1, state: api.Failed, class: api.BankAttentionRequired,
			fail: func(f *ebfake.Server) { f.Fail("/accounts/", 400, `{"error":"UNAUTHORIZED_ACCESS"}`) }},
		{name: "bank unreachable", connections: 1, contacts: 1, state: api.Failed, class: api.ProviderUnavailable,
			fail: func(f *ebfake.Server) { f.Fail("/accounts/", 503, `{"error":"ASPSP_ERROR"}`) }},
		{name: "bank's rate", connections: 1, contacts: 1, state: api.Failed, class: api.ProviderRateLimited,
			fail: func(f *ebfake.Server) { f.Fail("/accounts/", 429, `{"error":"ASPSP_RATE_LIMIT_EXCEEDED"}`) }},
		{name: "four contacts today", connections: 1, contacts: 0, state: api.Failed, class: api.BridgeRateLimited,
			before: func(s *vault.Session) {
				for range 4 {
					now := time.Now().Unix()
					if _, err := s.DB().ExecContext(context.Background(), `INSERT INTO fetch_attempts(connection_id, trigger_kind, started_at, provider_contacted_at,
                        finished_at, outcome) SELECT id, 'phone_authorized', ?, ?, ?, 'ok' FROM bank_connections`, now, now, now); err != nil {
						panic(err)
					}
				}
			}},
		{name: "more banks than one pass takes", connections: 9, contacts: 8, state: api.DeliveryReady, class: api.FetchIncomplete},
		{name: "one bank fails beside a good one", connections: 2, contacts: 2, state: api.DeliveryReady, class: api.ProviderUnavailable,
			fail: func(f *ebfake.Server) { f.Fail("/accounts/U-2/", 503, `{"error":"ASPSP_ERROR"}`) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			fake := ebfake.New()
			t.Cleanup(fake.Close)
			root, phone := enableBankingInstallation(t, fake, c.connections, c.before)
			if c.fail != nil {
				c.fail(fake)
			}
			st := syncThroughEnableBanking(t, fake, root, phone)
			if st.State != c.state || st.Class != c.class || (st.State == api.DeliveryReady) == st.DeliveryID.IsZero() {
				t.Fatalf("job: %s/%s (action %s), want %s/%s", st.State, st.Class, api.ActionFor(st.Class), c.state, c.class)
			}
			if n := fake.Count("GET /accounts/"); c.contacts >= 0 && countTransactions(fake) != c.contacts {
				t.Fatalf("%d transactions requests (%d account requests), want %d", countTransactions(fake), n, c.contacts)
			}
		})
	}
}

func countTransactions(fake *ebfake.Server) int {
	n := 0
	for _, r := range fake.Requests() {
		if len(r) > len("/transactions") && r[len(r)-len("/transactions"):] == "/transactions" {
			n++
		}
	}
	return n
}

// Control: with the fake answering, the same installation syncs to a delivery without a warning.
func TestEnableBankingSyncWithoutTroubleHasNoWarning(t *testing.T) {
	t.Parallel()
	fake := ebfake.New()
	t.Cleanup(fake.Close)
	root, phone := enableBankingInstallation(t, fake, 2, nil)
	if st := syncThroughEnableBanking(t, fake, root, phone); st.State != api.DeliveryReady || st.Class != api.None {
		t.Fatalf("job: %+v", st)
	}
}
