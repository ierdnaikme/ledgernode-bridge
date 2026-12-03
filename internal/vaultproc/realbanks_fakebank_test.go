//go:build fakebank

package vaultproc

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/ebfake"
	"github.com/ierdnaikme/ledgernode-bridge/internal/fakebank"
	"github.com/ierdnaikme/ledgernode-bridge/internal/fetch"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gcfake"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/providers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// realBanks gives the paired vault an Enable Banking application against the fake, with a key made
// in the vault, and one connected account whose rows the fake serves. It returns the providers'
// configuration a sync uses.
func realBanks(t *testing.T, v *pairedVault, fake *ebfake.Server, rows int) providers.Config {
	t.Helper()
	ctx := context.Background()
	cfg := providers.Config{PhoneHost: "bridge.example.com", EnableBankingAPI: fake.URL(), EnableBankingKeyBits: 2048}
	s, err := vault.Open(ctx, v.root, vault.Passphrase(testPassphrase), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	set, err := providers.New(s.DB().DB, cfg)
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
	if _, err := fakebank.Install(ctx, s.DB().DB, fakebank.Small, fakebank.EnableBanking, time.Now()); err != nil {
		t.Fatal(err)
	}
	account := &ebfake.Account{UID: fakebank.AccountUID, Name: "FAKE everyday", Currency: "EUR", IBAN: "XX0000000000000001", Balance: "1234.56"}
	for i := range rows {
		account.Rows = append(account.Rows, ebfake.Row{Reference: fmt.Sprintf("REF-%04d", i),
			Date: time.Now().AddDate(0, 0, -1-i%30).Format(time.DateOnly), Amount: fmt.Sprintf("%d.%02d", 10+i, i%100),
			Debit: i%3 != 0, Payee: "Example payee", Remittance: []string{fmt.Sprintf("Example %d", i)}})
	}
	fake.AddSession("FAKE-SESSION", time.Now().AddDate(0, 3, 0).Format(time.RFC3339), account)
	return cfg
}

func storedRows(t *testing.T, v *pairedVault) int {
	t.Helper()
	ctx := context.Background()
	s, err := vault.Open(ctx, v.root, vault.Passphrase(testPassphrase), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	var n int
	if err := s.DB().QueryRowContext(ctx, `SELECT count(*) FROM transactions`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSyncFetchesThroughTheRealEnableBankingClient(t *testing.T) {
	v := newPairedVault(t)
	fake := ebfake.New()
	t.Cleanup(fake.Close)
	cfg := realBanks(t, v, fake, 40)
	run := NewRunner(SyncConfig{Root: v.root, BridgeVersion: "1.0.0-test",
		Banks: func(db *sql.DB, _ time.Time) (fetch.TransactionSource, fetch.GoCardlessSource, error) {
			return providers.Sources(db, cfg)
		}})
	res := run(context.Background(), Job{ID: wire.NewUUID(), Recipient: v.tp.RecipientID,
		Credential: append([]byte(nil), v.tp.Credential...), AppVersion: "1.0.0 (1)", Deadline: time.Now().Add(api.ProcessingLimit)})
	if res.State != api.DeliveryReady || res.Class != api.None || res.Delivery.IsZero() {
		t.Fatalf("sync: %+v", res)
	}
	if n := storedRows(t, v); n != 40 {
		t.Fatalf("stored %d rows, want 40", n)
	}
	uid := "GET /accounts/" + fakebank.AccountUID
	if fake.Count(uid+"/transactions") != 1 || fake.Count(uid+"/balances") != 1 {
		t.Fatalf("requests: %v", fake.Requests())
	}
}

func TestTheFifthBankContactOfADayIsRefused(t *testing.T) {
	v := newPairedVault(t)
	fake := ebfake.New()
	t.Cleanup(fake.Close)
	cfg := realBanks(t, v, fake, 3)
	ctx := context.Background()
	s, err := vault.Open(ctx, v.root, vault.Passphrase(testPassphrase), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	src, gc, err := providers.Sources(s.DB().DB, cfg)
	if err != nil {
		t.Fatal(err)
	}
	transactions := "GET /accounts/" + fakebank.AccountUID + "/transactions"
	for i := 1; i <= fetch.MaximumAttemptsPerDay+1; i++ {
		out, err := s.Fetch(ctx, vault.FetchConfig{EnableBanking: src, GoCardless: gc, Recipient: v.tp.RecipientID,
			Deadline: time.Now().Add(api.ProcessingLimit)})
		if err != nil {
			t.Fatal(err)
		}
		if i <= fetch.MaximumAttemptsPerDay {
			if out.Class != api.None || fake.Count(transactions) != i {
				t.Fatalf("fetch %d: class %s, %d contacts", i, out.Class, fake.Count(transactions))
			}
			continue
		}
		if out.Class != api.BridgeRateLimited || fake.Count(transactions) != fetch.MaximumAttemptsPerDay {
			t.Fatalf("fetch %d: class %s, %d contacts; want bridge_rate_limited and no fifth contact", i, out.Class, fake.Count(transactions))
		}
	}
}

func TestSyncFetchesThroughTheRealGoCardlessClient(t *testing.T) {
	v := newPairedVault(t)
	const id, key = "0f3c1a52-7e44-4b0e-9d6a-5c2b8e1f4a77", "k3Yx9-QmT7vR2pLw8ZnB4cJd6HsF1aGe0uIoP5yE" //nolint:gosec // invented for the fake
	fake := gcfake.New(id, key)
	t.Cleanup(fake.Close)
	account := &gcfake.Account{ID: fakebank.AccountUID, Name: "FAKE everyday", Currency: "EUR", IBAN: "XX0000000000000000000001"}
	for i := range 12 {
		account.Rows = append(account.Rows, gcfake.Row{Reference: fmt.Sprintf("GC-%03d", i), Amount: fmt.Sprintf("-%d.50", 3+i),
			Date: time.Now().AddDate(0, 0, -1-i).Format(time.DateOnly), Payee: "Example payee", Remittance: fmt.Sprintf("Example %d", i)})
	}
	fake.AddInstitution(&gcfake.Institution{ID: "FAKE_INSTITUTION", Name: "FAKE bank", Countries: []string{"DE"}, Accounts: []*gcfake.Account{account}})
	cfg := providers.Config{PhoneHost: "bridge.example.com", GoCardlessAPI: fake.URL()}
	ctx := context.Background()
	s, err := vault.Open(ctx, v.root, vault.Passphrase(testPassphrase), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	set, err := providers.New(s.DB().DB, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := set.GoCardless.InstallCredentials(ctx, id, key); err != nil {
		t.Fatal(err)
	}
	set.Close()
	if _, err := fakebank.Install(ctx, s.DB().DB, fakebank.Small, fakebank.GoCardless, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	run := NewRunner(SyncConfig{Root: v.root, BridgeVersion: "1.0.0-test",
		Banks: func(db *sql.DB, _ time.Time) (fetch.TransactionSource, fetch.GoCardlessSource, error) {
			return providers.Sources(db, cfg)
		}})
	res := run(ctx, Job{ID: wire.NewUUID(), Recipient: v.tp.RecipientID, Credential: append([]byte(nil), v.tp.Credential...),
		AppVersion: "1.0.0 (1)", Deadline: time.Now().Add(api.ProcessingLimit)})
	if res.State != api.DeliveryReady || res.Class != api.None {
		t.Fatalf("sync: %+v; requests %v", res, fake.Requests())
	}
	if n := storedRows(t, v); n != 12 {
		t.Fatalf("stored %d rows, want 12", n)
	}
	if fake.Count("GET /api/v2/accounts/"+fakebank.AccountUID+"/transactions/") != 1 {
		t.Fatalf("requests: %v", fake.Requests())
	}
}
