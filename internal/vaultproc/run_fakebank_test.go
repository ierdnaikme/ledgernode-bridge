//go:build fakebank

package vaultproc

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/fakebank"
	"github.com/ierdnaikme/ledgernode-bridge/internal/fetch"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// install puts a fake bank's connection into the vault, as the admin page will.
func (v *pairedVault) install(t *testing.T, scenario fakebank.Scenario, provider string) {
	t.Helper()
	ctx := context.Background()
	s, err := vault.Open(ctx, v.root, vault.Passphrase(testPassphrase), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fakebank.Install(ctx, s.DB().DB, scenario, provider, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func (v *pairedVault) run(t *testing.T, ctx context.Context, scenario fakebank.Scenario) Result {
	t.Helper()
	run := NewRunner(SyncConfig{Root: v.root, BridgeVersion: "1.0.0-test", Banks: func(_ *sql.DB, now time.Time) (fetch.TransactionSource, fetch.GoCardlessSource, error) {
		b, err := fakebank.New(scenario, now)
		if err != nil {
			t.Fatal(err)
		}
		return b.EnableBanking(), b.GoCardless(), nil
	}})
	return run(ctx, Job{ID: wire.NewUUID(), Recipient: v.tp.RecipientID, Credential: append([]byte(nil), v.tp.Credential...),
		AppVersion: "1.0.0 (1)", Deadline: time.Now().Add(api.ProcessingLimit)})
}

// Every terminal state, from a scenario.
func TestRunnerStatesFromScenarios(t *testing.T) {
	t.Parallel()
	for _, provider := range []string{fakebank.EnableBanking, fakebank.GoCardless} {
		v := newPairedVault(t)
		v.install(t, fakebank.Small, provider)
		r := v.run(t, context.Background(), fakebank.Small)
		if r.State != api.DeliveryReady || r.Class != api.None || r.Delivery.IsZero() {
			t.Fatalf("%s small: %+v", provider, r)
		}
		// The delivery waits to be imported: the next sync fetches nothing.
		if r := v.run(t, context.Background(), fakebank.Small); r.State != api.Failed || r.Class != api.DeliveryOpen {
			t.Fatalf("%s with a delivery open: %+v", provider, r)
		}
	}
	for scenario, want := range map[fakebank.Scenario]api.Class{
		fakebank.ConsentExpired: api.BankAttentionRequired,
		fakebank.RateLimited:    api.ProviderRateLimited,
		fakebank.Unavailable:    api.ProviderUnavailable,
	} {
		v := newPairedVault(t)
		v.install(t, scenario, fakebank.EnableBanking)
		if r := v.run(t, context.Background(), scenario); r.State != api.Failed || r.Class != want {
			t.Fatalf("%s: %+v, want failed/%s", scenario, r, want)
		}
	}
	// No bank connected: every bank (none) was checked and nothing came.
	v := newPairedVault(t)
	if r := v.run(t, context.Background(), fakebank.Small); r.State != api.NoChanges || r.Class != api.None {
		t.Fatalf("no banks: %+v", r)
	}
}

// A job whose work ended (its limit, or the process stopping it) is interrupted.
func TestRunnerInterrupted(t *testing.T) {
	t.Parallel()
	v := newPairedVault(t)
	v.install(t, fakebank.Small, fakebank.EnableBanking)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := v.run(t, ctx, fakebank.Small); r.State != api.Failed || r.Class != api.Interrupted {
		t.Fatalf("cancelled: %+v", r)
	}
	// Control: the same vault then syncs.
	if r := v.run(t, context.Background(), fakebank.Small); r.State != api.DeliveryReady {
		t.Fatalf("after: %+v", r)
	}
}

// A phone revoked before its job runs opens nothing.
func TestRunnerRevoked(t *testing.T) {
	t.Parallel()
	v := newPairedVault(t)
	s, err := vault.Open(context.Background(), v.root, vault.Passphrase(testPassphrase), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	conn := s.ConnectorID()
	_ = s.Close()
	if err := markers.Write(v.root, conn, v.tp.RecipientID); err != nil {
		t.Fatal(err)
	}
	if r := v.run(t, context.Background(), fakebank.Small); r.State != api.Failed || r.Class != api.Internal {
		t.Fatalf("revoked: %+v", r)
	}
}
