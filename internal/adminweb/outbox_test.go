package adminweb

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/limits"
	"github.com/ierdnaikme/ledgernode-bridge/internal/outbox"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// inVault runs statements in the vault at root, opened with the test passphrase.
func inVault(t *testing.T, root vaultfs.Root, stmts ...string) {
	t.Helper()
	ctx := context.Background()
	v, err := vault.Open(ctx, root, vault.Passphrase([]byte(testPass)), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range stmts {
		if _, err := v.DB().ExecContext(ctx, q); err != nil {
			_ = v.Close()
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
}

// The fixture's row content, which no page may show.
var fixtureRowText = []string{"Fixture Grocer 77", "123.45", "REF-FIXTURE-0042", "Invoice 9981 FIXTURE"}

func TestOutboxPageShowsWhatIsLeftOutButNoRowContent(t *testing.T) {
	clk := newFakeClock()
	root := newTestVault(t, testPass)
	digest := strings.Repeat("ab", 32)
	inVault(t, root,
		`INSERT INTO bank_connections(id, eb_session_id, aspsp_name, aspsp_country, valid_until, created_at, updated_at)
         VALUES (x'00000000000040008000000000000001', 'session-1', 'Example bank', 'DE', 2000000000, 1, 1)`,
		`INSERT INTO bank_accounts(source_account_key, connection_id, eb_account_uid, name, currency, iban_masked,
         created_at, updated_at) VALUES (x'00000000000040008000000000000002', x'00000000000040008000000000000001', 'uid-1',
         'Example current account', 'EUR', 'XX00 **** 0001', 1, 1)`,
		`INSERT INTO transactions(source_account_key, identity_kind, identity, entry_reference, booking_date, amount_text,
         currency, credit_debit, status, remittance_json, counterparty_name, source_content_digest, first_seen_at,
         last_changed_at, fetched_at) VALUES (x'00000000000040008000000000000002', 'reference', 'REF-FIXTURE-0042',
         'REF-FIXTURE-0042', '2026-11-30', '123.45', 'EUR', 'debit', 'booked', '["Invoice 9981 FIXTURE"]',
         'Fixture Grocer 77', '`+digest+`', 1, 1, 1)`,
		`INSERT INTO left_out_accounts(source_account_key, reason, bridge_version, app_version, after_revision, left_out_at)
         VALUES (x'00000000000040008000000000000002', 'decode.account_name_empty', '1.0.0', '1.2.0 (120)', 0, 1764763200)`,
		`INSERT INTO left_out_rows(source_content_digest, reason, bridge_version, app_version, left_out_at)
         VALUES (x'`+digest+`', 'decode.amount_invalid', '1.0.0', '1.2.0 (120)', 1764763200)`,
		`INSERT INTO builds_paused(singleton, reason, bridge_version, app_version, paused_at)
         VALUES (1, 'decode.unknown', '1.0.0', '1.2.0 (120)', 1764763200)`,
	)
	srv, _, _ := newTestServer(t, root, clk, limits.New(clk.Now))
	a := signIn(t, srv.Handler(front.AdminPort), testPass)
	body := a.get("/ui/outbox").Body.String()
	for _, want := range []string{"Nothing waits.", "Example current account XX00 **** 0001", "decode.account_name_empty",
		"decode.amount_invalid", "<dt>Rows</dt><dd>1</dd>", "Builds are paused", "decode.unknown", "(1.2.0 (120)) changes"} {
		if !strings.Contains(body, want) {
			t.Errorf("outbox page lacks %q", want)
		}
	}
	for _, never := range append(fixtureRowText, digest) {
		if strings.Contains(body, never) {
			t.Errorf("outbox page shows row content %q", never)
		}
	}
}

func TestOutboxTemplateShowsAWaitingDelivery(t *testing.T) {
	d := outboxData{Read: true, RotationOwed: true, Waiting: []waitingView{{ID: wire.NewUUID().String(), State: "open",
		Created: "2026-12-03 10:00 UTC", LastAck: "2026-12-03 11:00 UTC", VoidAt: "2027-01-02 11:00 UTC", Batches: 3, Acked: 1,
		Rows: 812, Size: byteSize(5 << 20)}}, RowsLeftOut: []outbox.LeftOutRows{{Reason: "context_cap", BridgeVersion: "1.0.0", Count: 4}}}
	var buf bytes.Buffer
	if err := pages.ExecuteTemplate(&buf, "page-outbox", pageData{Title: "Outbox", Nav: "outbox", Page: d}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Open: the phone imports it", "3 (1 acknowledged), 812 rows, 5.0 MiB", "2027-01-02 11:00 UTC",
		"lnbridge rotate", "context passed the batch", "<dt>Rows</dt><dd>4</dd>"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("lacks %q", want)
		}
	}
}
