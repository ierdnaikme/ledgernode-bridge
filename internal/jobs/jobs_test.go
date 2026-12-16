package jobs

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

var t0 = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

func record(recipient wire.UUID, body string, at time.Time) Record {
	return Record{JobID: wire.NewUUID(), RecipientID: recipient, IdempotencyKey: wire.NewUUID(),
		BodySHA256: wire.SHA256([]byte(body)), State: api.Queued, Class: api.None, AcceptedAt: at,
		ExpiresAt: at.Add(api.ProcessingLimit)}
}

func TestRecordsSurviveAndRetriesFindThem(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, t0)
	if err != nil {
		t.Fatal(err)
	}
	phone := wire.NewUUID()
	r := record(phone, "body", t0)
	if err := s.Add(r); err != nil {
		t.Fatal(err)
	}
	got, err := s.Find(phone, r.IdempotencyKey, wire.SHA256([]byte("body")), t0)
	if err != nil || got == nil || string(got.Accepted()) != string(api.AcceptedBody(r.JobID, r.ExpiresAt)) {
		t.Fatalf("a retry: %+v, %v", got, err)
	}
	if _, err := s.Find(phone, r.IdempotencyKey, wire.SHA256([]byte("other")), t0); !errors.Is(err, ErrConflict) {
		t.Fatalf("another body: %v", err)
	}
	// Control: another key, or another pairing with the same key, finds nothing.
	if got, err := s.Find(phone, wire.NewUUID(), wire.SHA256([]byte("body")), t0); got != nil || err != nil {
		t.Fatalf("another key: %+v, %v", got, err)
	}
	if got, _ := s.Find(wire.NewUUID(), r.IdempotencyKey, wire.SHA256([]byte("body")), t0); got != nil {
		t.Fatal("another pairing's record")
	}
	if _, ok := s.Running(); !ok {
		t.Fatal("a queued job is not running")
	}
	if _, ok := s.Get(wire.NewUUID(), r.JobID, t0); ok {
		t.Fatal("another pairing reads the job")
	}
	delivery := wire.NewUUID()
	if err := s.Update(r.JobID, api.Running, api.None, wire.UUID{}, t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(r.JobID, api.DeliveryReady, api.FetchIncomplete, delivery, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	// A job that is over changes no more.
	if err := s.Update(r.JobID, api.Failed, api.Internal, wire.UUID{}, t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	// A state the table forbids is refused.
	r2 := record(phone, "b2", t0)
	_ = s.Add(r2)
	if err := s.Update(r2.JobID, api.NoChanges, api.FetchIncomplete, wire.UUID{}, t0); err == nil {
		t.Fatal("no_changes with a warning stored")
	}

	// A new front reads them back; the one that was not over is interrupted.
	s2, err := Open(dir, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	got, ok := s2.Get(phone, r.JobID, t0.Add(time.Hour))
	if !ok || got.State != api.DeliveryReady || got.Class != api.FetchIncomplete || got.DeliveryID != delivery || !got.TerminalAt.Equal(t0.Add(time.Minute)) {
		t.Fatalf("after a restart: %+v", got)
	}
	got, _ = s2.Get(phone, r2.JobID, t0.Add(time.Hour))
	if got.State != api.Failed || got.Class != api.Interrupted || !got.TerminalAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("the running job after a restart: %+v", got)
	}
	if _, ok := s2.Running(); ok {
		t.Fatal("still running after a restart")
	}
}

func TestRecordsKeptADay(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, t0)
	phone := wire.NewUUID()
	r := record(phone, "body", t0)
	_ = s.Add(r)
	_ = s.Update(r.JobID, api.NoChanges, api.None, wire.UUID{}, t0)
	// Control: a day after it ended it is still there.
	if _, ok := s.Get(phone, r.JobID, t0.Add(Keep)); !ok {
		t.Fatal("gone within a day")
	}
	// Nothing added since: the lookup itself deletes the record past its day.
	if got, err := s.Find(phone, r.IdempotencyKey, wire.SHA256([]byte("body")), t0.Add(Keep+time.Second)); got != nil || err != nil {
		t.Fatalf("found beyond a day: %+v, %v", got, err)
	}
	if _, ok := s.Get(phone, r.JobID, t0.Add(Keep+time.Second)); ok {
		t.Fatal("kept beyond a day")
	}
	if _, err := os.Stat(filepath.Join(dir, r.JobID.String()+suffix)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("its file: %v", err)
	}
	// Reopening prunes as well.
	r = record(phone, "body", t0)
	_ = s.Add(r)
	_ = s.Update(r.JobID, api.Failed, api.Internal, wire.UUID{}, t0)
	s2, _ := Open(dir, t0.Add(2*Keep))
	if len(s2.IDs()) != 0 {
		t.Fatal("an old record survived a restart")
	}
}

func TestDamagedRecordsAreDropped(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, t0)
	r := record(wire.NewUUID(), "body", t0)
	_ = s.Add(r)
	good := filepath.Join(dir, r.JobID.String()+suffix)
	b, _ := os.ReadFile(good) //nolint:gosec // the test's own directory
	other := filepath.Join(dir, wire.NewUUID().String()+suffix)
	for path, content := range map[string][]byte{
		other:                                  b, // a record under another job's name
		filepath.Join(dir, "x.job"):            []byte("{}"),
		filepath.Join(dir, durable.TempPrefix): []byte("half"),
	} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s2, err := Open(dir, t0)
	if err != nil {
		t.Fatal(err)
	}
	if ids := s2.IDs(); len(ids) != 1 || ids[0] != r.JobID {
		t.Fatalf("records %v", ids)
	}
	if _, err := os.Stat(other); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a misnamed record was kept")
	}
}

// Without room the record is not stored, and the error says so: front answers 507.
func TestNoRoomForARecord(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, t0)
	restore := durable.SetHooks(durable.Hooks{Point: func(string) error { return syscall.ENOSPC }})
	err := s.Add(record(wire.NewUUID(), "body", t0))
	restore()
	if !errors.Is(err, ErrNoRoom) {
		t.Fatalf("no room: %v", err)
	}
	if len(s.IDs()) != 0 {
		t.Fatal("a record held that is not stored")
	}
	// Control: with room it is stored.
	if err := s.Add(record(wire.NewUUID(), "body", t0)); err != nil {
		t.Fatal(err)
	}
}
