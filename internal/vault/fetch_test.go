//go:build fakebank

package vault

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
	"github.com/ierdnaikme/ledgernode-bridge/internal/fakebank"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// syncHarness is a vault with a paired phone, no open delivery, and a fake bank installed.
type syncHarness struct {
	s         *Session
	recipient wire.UUID
	bank      *fakebank.Bank
	now       time.Time
}

func newSyncHarness(t *testing.T, scenario fakebank.Scenario, provider string) *syncHarness {
	t.Helper()
	root := setup(t)
	s, err := open(t, root, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	recipient, _ := pairTestPhone(t, s)
	// pairTestPhone leaves a delivery open; a sync's tests start without one.
	if _, err := s.DB().ExecContext(context.Background(),
		`UPDATE deliveries SET state = 'settled', ended_at = created_at`); err != nil {
		t.Fatal(err)
	}
	bank, err := fakebank.New(scenario, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fakebank.Install(context.Background(), s.DB().DB, scenario, provider, testNow); err != nil {
		t.Fatal(err)
	}
	return &syncHarness{s: s, recipient: recipient, bank: bank, now: testNow}
}

func (h *syncHarness) config() FetchConfig {
	return h.configWith(h.bank.EnableBanking())
}

func (h *syncHarness) configWith(source interface {
	Transactions(context.Context, string, string, string) ([]eb.Transaction, error)
}) FetchConfig {
	return FetchConfig{
		EnableBanking: source,
		GoCardless:    h.bank.GoCardless(),
		Recipient:     h.recipient,
		Deadline:      h.now.Add(api.ProcessingLimit),
		Now:           func() time.Time { return h.now },
	}
}

func (h *syncHarness) fetch(t *testing.T) FetchOutcome {
	t.Helper()
	out, err := h.s.Fetch(context.Background(), h.config())
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (h *syncHarness) rows(t *testing.T) int {
	t.Helper()
	return count(t, h.s, `SELECT count(*) FROM transactions`)
}

func TestFetchClassesFromScenarios(t *testing.T) {
	for _, provider := range []string{fakebank.EnableBanking, fakebank.GoCardless} {
		for scenario, want := range map[fakebank.Scenario]api.Class{
			fakebank.Small:          api.None,
			fakebank.ConsentExpired: api.BankAttentionRequired,
			fakebank.RateLimited:    api.ProviderRateLimited,
			fakebank.Unavailable:    api.ProviderUnavailable,
		} {
			h := newSyncHarness(t, scenario, provider)
			out := h.fetch(t)
			if out.Class != want || !out.Contacted || h.bank.Calls(fakebank.AccountUID) != 1 {
				t.Errorf("%s %s: class %s, contacted %v, %d calls; want %s", provider, scenario, out.Class,
					out.Contacted, h.bank.Calls(fakebank.AccountUID), want)
			}
			wantRows := 0
			if scenario == fakebank.Small {
				wantRows = 5
			}
			if n := h.rows(t); n != wantRows {
				t.Errorf("%s %s: %d rows stored, want %d", provider, scenario, n, wantRows)
			}
		}
	}
}

func TestFetchKeepsToFourContactsADay(t *testing.T) {
	h := newSyncHarness(t, fakebank.Small, fakebank.EnableBanking)
	for i := range 4 {
		h.now = testNow.Add(time.Duration(i) * time.Hour)
		if out := h.fetch(t); out.Class != api.None {
			t.Fatalf("contact %d: %s", i+1, out.Class)
		}
	}
	h.now = testNow.Add(5 * time.Hour)
	if out := h.fetch(t); out.Class != api.BridgeRateLimited {
		t.Fatalf("a fifth contact in a day: %s", out.Class)
	}
	if calls := h.bank.Calls(fakebank.AccountUID); calls != 4 {
		t.Fatalf("the bank was asked %d times", calls)
	}
	// A day after the first contact, one is free again.
	h.now = testNow.Add(24*time.Hour + time.Minute)
	if out := h.fetch(t); out.Class != api.None {
		t.Fatalf("the next day: %s", out.Class)
	}
}

func TestFetchBlockedBeforeAnyContact(t *testing.T) {
	for _, tc := range []struct {
		name  string
		block func(t *testing.T, h *syncHarness)
		want  api.Class
	}{
		{"rotation owed", func(t *testing.T, h *syncHarness) {
			exec(t, h.s, `UPDATE vault_state SET rotation_owed = 1`)
		}, api.RotationOwed},
		{"builds paused", func(t *testing.T, h *syncHarness) {
			exec(t, h.s, `INSERT INTO builds_paused(singleton, reason, bridge_version, app_version, paused_at)
                VALUES (1, 'nothing named', '1.0.0', '1.0.0', 0)`)
		}, api.BuildsPaused},
		{"delivery open", func(t *testing.T, h *syncHarness) {
			exec(t, h.s, `UPDATE deliveries SET state = 'open', ended_at = NULL`)
		}, api.DeliveryOpen},
		{"disk full", func(t *testing.T, h *syncHarness) {
			freeBytes = func(string) (uint64, error) { return BatchRoom, nil }
			t.Cleanup(func() { freeBytes = durable.FreeBytes })
		}, api.DiskFull},
	} {
		h := newSyncHarness(t, fakebank.Small, fakebank.EnableBanking)
		tc.block(t, h)
		out := h.fetch(t)
		if out.Class != tc.want || out.Contacted || h.bank.Calls(fakebank.AccountUID) != 0 || h.rows(t) != 0 {
			t.Errorf("%s: class %s, contacted %v, %d calls, %d rows", tc.name, out.Class, out.Contacted,
				h.bank.Calls(fakebank.AccountUID), h.rows(t))
		}
	}

	// Several at once: the first in the spec's order is reported.
	h := newSyncHarness(t, fakebank.Small, fakebank.EnableBanking)
	exec(t, h.s, `UPDATE deliveries SET state = 'open', ended_at = NULL`)
	exec(t, h.s, `UPDATE vault_state SET rotation_owed = 1`)
	if out := h.fetch(t); out.Class != api.RotationOwed || !slices.Contains(out.Seen, api.DeliveryOpen) {
		t.Fatalf("class %s, seen %v", out.Class, out.Seen)
	}
}

func exec(t *testing.T, s *Session, q string) {
	t.Helper()
	if _, err := s.DB().ExecContext(context.Background(), q); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// markingSource writes the pairing's revoke marker while the bank answers, as revoke-phone run
// during a sync would: after the first contact, before the rows are committed.
type markingSource struct {
	inner  *fakebank.EnableBankingSource
	mark   func() error
	marked bool
}

func (m *markingSource) Transactions(ctx context.Context, uid, from, to string) ([]eb.Transaction, error) {
	rows, err := m.inner.Transactions(ctx, uid, from, to)
	if !m.marked {
		m.marked = true
		if merr := m.mark(); merr != nil {
			return nil, merr
		}
	}
	return rows, err
}

func TestMarkerDuringAFetchStopsItAndTheRunRotates(t *testing.T) {
	h := newSyncHarness(t, fakebank.Small, fakebank.EnableBanking)
	epoch, gen := h.s.Epoch(), h.s.Generation()
	source := &markingSource{inner: h.bank.EnableBanking(), mark: func() error {
		return markers.Write(h.s.root, h.s.ConnectorID(), h.recipient)
	}}
	out, err := h.s.Fetch(context.Background(), h.configWith(source))
	if err != nil {
		t.Fatal(err)
	}
	if !out.MarkerStopped || !out.Revoked || out.Class != api.Internal {
		t.Fatalf("outcome %+v", out)
	}
	if h.rows(t) != 0 {
		t.Fatalf("%d rows committed after the marker", h.rows(t))
	}
	if n := count(t, h.s, `SELECT count(*) FROM pairing`); n != 0 {
		t.Fatalf("the pairing is still stored")
	}
	if h.s.Epoch() != epoch+1 || h.s.Generation() == gen {
		t.Fatalf("no rotation: epoch %d -> %d", epoch, h.s.Epoch())
	}
	g, err := gate.ReadFile(h.s.root, h.s.Generation())
	if err != nil {
		t.Fatal(err)
	}
	for _, slot := range g.Slots {
		if slot.RecipientID == h.recipient {
			t.Fatal("the new gate still lists the revoked phone's slot")
		}
	}
	if g.RotationOwed {
		t.Fatal("a rotation is still owed")
	}

	// Control: the same fetch without the marker stores the rows and rotates nothing.
	c := newSyncHarness(t, fakebank.Small, fakebank.EnableBanking)
	epoch = c.s.Epoch()
	quiet := &markingSource{inner: c.bank.EnableBanking(), mark: func() error { return nil }}
	out, err = c.s.Fetch(context.Background(), c.configWith(quiet))
	if err != nil || out.MarkerStopped || out.Class != api.None || c.rows(t) != 5 || c.s.Epoch() != epoch {
		t.Fatalf("control: %+v, %v, %d rows, epoch %d", out, err, c.rows(t), c.s.Epoch())
	}
}

func TestMarkerBeforeTheFirstContactStopsTheFetch(t *testing.T) {
	h := newSyncHarness(t, fakebank.Small, fakebank.EnableBanking)
	epoch := h.s.Epoch()
	if err := markers.Write(h.s.root, h.s.ConnectorID(), h.recipient); err != nil {
		t.Fatal(err)
	}
	out := h.fetch(t)
	if !out.MarkerStopped || !out.Revoked || h.bank.Calls(fakebank.AccountUID) != 0 {
		t.Fatalf("outcome %+v, %d calls", out, h.bank.Calls(fakebank.AccountUID))
	}
	if h.s.Epoch() != epoch+1 || count(t, h.s, `SELECT count(*) FROM pairing`) != 0 {
		t.Fatalf("epoch %d -> %d, the pairing stays: the run did not settle", epoch, h.s.Epoch())
	}

	// A marker for a recipient this vault never paired stops nothing.
	c := newSyncHarness(t, fakebank.Small, fakebank.EnableBanking)
	if err := markers.Write(c.s.root, c.s.ConnectorID(), wire.NewUUID()); err != nil {
		t.Fatal(err)
	}
	if out := c.fetch(t); out.MarkerStopped || out.Class != api.None || c.rows(t) != 5 {
		t.Fatalf("a stranger's marker: %+v, %d rows", out, c.rows(t))
	}
}
