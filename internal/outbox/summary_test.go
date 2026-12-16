package outbox

import (
	"context"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

func TestSummaryReadsWhatWaitsAndWhatIsLeftOut(t *testing.T) {
	c := newCutDB(t)
	ctx := context.Background()
	at := testNow.Unix()

	empty, err := ReadSummary(ctx, c.db)
	if err != nil || len(empty.Waiting) != 0 || empty.BuildsPaused != nil || empty.LastSettled != nil || len(empty.LeftOut) != 0 {
		t.Fatalf("an empty outbox: %+v %v", empty, err)
	}

	open, settled := wire.NewUUID(), wire.NewUUID()
	run(t, c.db, `INSERT INTO deliveries(delivery_id, recipient_id, state, created_at, last_ack_at, ended_at, batch_count,
        from_revision, to_revision) VALUES (?, ?, 'settled', ?, ?, ?, 1, 0, 5)`, settled.Bytes(), c.recipient.Bytes(), at-7200, at-7100, at-7000)
	run(t, c.db, `INSERT INTO deliveries(delivery_id, recipient_id, state, created_at, last_ack_at, batch_count,
        from_revision, to_revision) VALUES (?, ?, 'open', ?, ?, 2, 5, 20)`, open.Bytes(), c.recipient.Bytes(), at-600, at-60)
	for n, acked := range []any{at - 60, nil} {
		run(t, c.db, `INSERT INTO batches(export_id, delivery_id, number, size, sha256, row_count, first_revision,
            last_revision, acked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, wire.NewUUID().Bytes(), open.Bytes(), n+1, 1000*(n+1),
			make([]byte, 32), 7+n, 6+8*n, 13+7*n, acked)
	}
	run(t, c.db, `INSERT INTO left_out_accounts(source_account_key, reason, bridge_version, app_version, after_revision,
        left_out_at) VALUES (?, 'decode.account_name_empty', '1.0.0', '1.2.0 (120)', 5, ?)`, c.account[:], at)
	for i, reason := range []string{"decode.amount_invalid", "decode.amount_invalid", "context_cap"} {
		digest := make([]byte, 32)
		digest[0] = byte(i + 1)
		var app any = "1.2.0 (120)"
		if reason == "context_cap" {
			app = nil
		}
		run(t, c.db, `INSERT INTO left_out_rows(source_content_digest, reason, bridge_version, app_version, left_out_at)
            VALUES (?, ?, '1.0.0', ?, ?)`, digest, reason, app, at)
	}
	run(t, c.db, `INSERT INTO builds_paused(singleton, reason, bridge_version, app_version, paused_at)
        VALUES (1, 'decode.unknown', '1.0.0', '1.2.0 (120)', ?)`, at)

	s, err := ReadSummary(ctx, c.db)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Waiting) != 1 || s.Waiting[0].ID != open || s.Waiting[0].State != "open" || len(s.Waiting[0].Batches) != 2 {
		t.Fatalf("waiting: %+v", s.Waiting)
	}
	w := s.Waiting[0]
	if !w.Batches[0].Acked || w.Batches[1].Acked || w.Batches[1].Size != 2000 || w.Batches[0].Rows != 7 {
		t.Fatalf("batches: %+v", w.Batches)
	}
	if want := time.Unix(at-60, 0).UTC().Add(VoidAfter); !w.VoidAt.Equal(want) {
		t.Fatalf("void at %v, want %v (30 days after the last acknowledgement)", w.VoidAt, want)
	}
	if s.LastSettled == nil || s.LastSettled.Unix() != at-7000 {
		t.Fatalf("last settled: %v", s.LastSettled)
	}
	if len(s.LeftOut) != 1 || s.LeftOut[0].Name != "Example current account XX00 **** 0001" || s.LeftOut[0].Reason != "decode.account_name_empty" {
		t.Fatalf("left-out accounts: %+v", s.LeftOut)
	}
	if len(s.RowsLeftOut) != 2 || s.RowsLeftOut[0] != (LeftOutRows{Reason: "context_cap", BridgeVersion: "1.0.0", Count: 1}) ||
		s.RowsLeftOut[1] != (LeftOutRows{Reason: "decode.amount_invalid", BridgeVersion: "1.0.0", AppVersion: "1.2.0 (120)", Count: 2}) {
		t.Fatalf("rows left out: %+v", s.RowsLeftOut)
	}
	if s.BuildsPaused == nil || s.BuildsPaused.Reason != "decode.unknown" || s.BuildsPaused.AppVersion != "1.2.0 (120)" {
		t.Fatalf("builds paused: %+v", s.BuildsPaused)
	}
}
