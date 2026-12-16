package gocardless

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

// expireStarted moves the clock past the lifetime of the state startedFixture stored.
func (f *authFixture) expireStarted() {
	f.service.now = func() time.Time { return authNow.Add(21 * time.Minute) }
}

func TestSweepDeletesAnExpiredStatesRequisitionAndForgetsIt(t *testing.T) {
	f := startedFixture(t)
	f.expireStarted()

	if err := f.service.SweepAbandonedRequisitions(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.deletes(); len(got) != 1 || got[0] != "DELETE /api/v2/requisitions/req-1/" {
		t.Fatalf("deletes = %v", got)
	}
	if rows := f.states(t); len(rows) != 1 || rows[0].status != "failed" || rows[0].stage != "expired" || rows[0].requisition != "" {
		t.Fatalf("states = %+v", rows)
	}

	if err := f.service.SweepAbandonedRequisitions(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.deletes(); len(got) != 1 {
		t.Fatalf("a confirmed deletion was repeated: %v", got)
	}
}

func TestSweepLeavesAUnexpiredStateAlone(t *testing.T) {
	f := startedFixture(t)

	if err := f.service.SweepAbandonedRequisitions(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.deletes(); len(got) != 0 {
		t.Fatalf("deletes = %v", got)
	}
	if rows := f.states(t); rows[0].status != "pending" || rows[0].requisition != "req-1" {
		t.Fatalf("states = %+v", rows)
	}
}

func TestSweepKeepsTheRowWhenTheDeletionIsNotConfirmed(t *testing.T) {
	f := startedFixture(t)
	f.expireStarted()
	f.mock.deleteStatus = http.StatusInternalServerError

	if err := f.service.SweepAbandonedRequisitions(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.deletes(); len(got) != 1 {
		t.Fatalf("deletes = %v", got)
	}
	if rows := f.states(t); rows[0].requisition != "req-1" {
		t.Fatalf("an unconfirmed deletion forgot the requisition: %+v", rows)
	}

	// The next sweep retries it, and an already-deleted requisition counts as confirmed.
	f.mock.deleteStatus = http.StatusNotFound
	if err := f.service.SweepAbandonedRequisitions(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rows := f.states(t); rows[0].requisition != "" {
		t.Fatalf("states = %+v", rows)
	}
}

func TestSweepWithoutCredentialsCallsNothingAndKeepsTheRows(t *testing.T) {
	f := startedFixture(t)
	f.expireStarted()
	before := len(f.mock.seen())
	f.service.client = NewClient(nil, ClientConfig{BaseURL: "http://127.0.0.1:1"})

	if err := f.service.SweepAbandonedRequisitions(context.Background()); err != nil {
		t.Fatalf("err = %v", err)
	}
	if after := len(f.mock.seen()); after != before {
		t.Fatalf("calls = %d, want %d", after, before)
	}
	if rows := f.states(t); rows[0].requisition != "req-1" {
		t.Fatalf("states = %+v", rows)
	}
}

func TestLateCallbackForAnExpiredStateDeletesItsRequisition(t *testing.T) {
	f := startedFixture(t)
	f.expireStarted()

	if _, err := f.service.CompleteAuthorization(context.Background(), callbackState); !errors.Is(err, ErrInvalidAuthorization) {
		t.Fatalf("err = %v", err)
	}
	if got := f.deletes(); len(got) != 1 || got[0] != "DELETE /api/v2/requisitions/req-1/" {
		t.Fatalf("deletes = %v", got)
	}
	if rows := f.states(t); rows[0].requisition != "" {
		t.Fatalf("states = %+v", rows)
	}
}

func TestStartAbandonedSweepIsTrackedByWait(t *testing.T) {
	f := startedFixture(t)
	f.expireStarted()

	f.service.StartAbandonedSweep()
	f.service.Wait()
	if got := f.deletes(); len(got) != 1 {
		t.Fatalf("deletes = %v", got)
	}
}
