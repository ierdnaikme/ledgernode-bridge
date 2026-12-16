package gocardless

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

var callbackState = encodeToken(bytes.Repeat([]byte{7}, 32))

func startedFixture(t *testing.T) *authFixture {
	t.Helper()
	f := newAuthFixture(t, "https://connector.example.com")
	if _, err := f.service.StartAuthorization(context.Background(), "BANK_LU", "LU", ""); err != nil {
		t.Fatal(err)
	}

	return f
}

// deletes waits for the background cleanups, then lists the deletions the provider saw.
func (f *authFixture) deletes() []string {
	f.service.Wait()
	var out []string
	for _, request := range f.mock.seen() {
		if strings.HasPrefix(request, "DELETE") {
			out = append(out, request)
		}
	}

	return out
}

func TestCompleteAuthorizationClaimsAndReadsTheRequisition(t *testing.T) {
	f := startedFixture(t)
	result, err := f.service.CompleteAuthorization(context.Background(), callbackState)
	if err != nil || result.Accounts != 1 || result.Added != 1 {
		t.Fatalf("result = %+v err = %v", result, err)
	}
	rows := f.states(t)
	if len(rows) != 1 || rows[0].status != "completed" {
		t.Fatalf("states = %+v", rows)
	}
	if got := f.deletes(); len(got) != 0 {
		t.Fatalf("verified requisition deleted: %v", got)
	}
	if _, err := f.service.CompleteAuthorization(context.Background(), callbackState); !errors.Is(err, ErrInvalidAuthorization) {
		t.Fatalf("replay err = %v", err)
	}
}

func TestCompleteAuthorizationRejectsInvalidStates(t *testing.T) {
	f := startedFixture(t)
	other := encodeToken(bytes.Repeat([]byte{8}, 32))
	for name, value := range map[string]string{
		"empty":     "",
		"short":     "abc",
		"unknown":   other,
		"padded":    callbackState + "=",
		"not 32 in": encodeToken([]byte{1, 2, 3}),
	} {
		if _, err := f.service.CompleteAuthorization(context.Background(), value); !errors.Is(err, ErrInvalidAuthorization) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	if rows := f.states(t); rows[0].status != "pending" {
		t.Fatalf("an invalid state burned the pending one: %+v", rows)
	}
	if got := f.deletes(); len(got) != 0 {
		t.Fatalf("deleted %v", got)
	}
}

func TestCompleteAuthorizationRejectsAnotherProvidersState(t *testing.T) {
	f := startedFixture(t)
	if _, err := f.database.ExecContext(context.Background(), "UPDATE auth_sessions SET provider = 'enable_banking'"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.CompleteAuthorization(context.Background(), callbackState); !errors.Is(err, ErrInvalidAuthorization) {
		t.Fatalf("err = %v", err)
	}
	if rows := f.states(t); rows[0].status != "pending" {
		t.Fatalf("states = %+v", rows)
	}
}

func TestCompleteAuthorizationExpiredStateIsInvalid(t *testing.T) {
	f := startedFixture(t)
	f.service.now = func() time.Time { return authNow.Add(21 * time.Minute) }
	if _, err := f.service.CompleteAuthorization(context.Background(), callbackState); !errors.Is(err, ErrInvalidAuthorization) {
		t.Fatalf("err = %v", err)
	}
}

func TestCompleteAuthorizationFailuresDeleteTheRequisition(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"not linked", 200, `{"id":"req-1","status":"CR","accounts":[],"link":"https://ob.example.com/x","agreement":"agr-1","institution_id":"BANK_LU"}`, ErrNotLinked},
		{"rejected", 200, `{"id":"req-1","status":"RJ","accounts":["a"],"link":"https://ob.example.com/x","agreement":"agr-1","institution_id":"BANK_LU"}`, ErrNotLinked},
		{"no accounts", 200, `{"id":"req-1","status":"LN","accounts":[],"link":"https://ob.example.com/x","agreement":"agr-1","institution_id":"BANK_LU"}`, ErrNoAccounts},
		{"other institution", 200, `{"id":"req-1","status":"LN","accounts":["a"],"link":"https://ob.example.com/x","agreement":"agr-1","institution_id":"OTHER"}`, ErrMalformedResponse},
		{"other requisition", 200, `{"id":"req-2","status":"LN","accounts":["a"],"link":"https://ob.example.com/x","agreement":"agr-1","institution_id":"BANK_LU"}`, ErrMalformedResponse},
		{"gone", 404, ``, ErrConsentExpired},
		{"unavailable", 503, ``, ErrBankUnavailable},
	}
	for _, tc := range cases {
		f := startedFixture(t)
		f.mock.readStatus, f.mock.readRequisition = tc.status, tc.body
		if _, err := f.service.CompleteAuthorization(context.Background(), callbackState); !errors.Is(err, tc.want) {
			t.Fatalf("%s: err = %v", tc.name, err)
		}
		if got := f.deletes(); len(got) != 1 || got[0] != "DELETE /api/v2/requisitions/req-1/" {
			t.Fatalf("%s: deletes = %v", tc.name, got)
		}
		if rows := f.states(t); rows[0].status != "failed" || rows[0].stage != "callback" {
			t.Fatalf("%s: states = %+v", tc.name, rows)
		}
	}
}

// returnsPromptly runs call and fails if it does not return while the provider is still holding
// every deletion. A synchronous cleanup would block here until its own timeout.
func returnsPromptly(t *testing.T, call func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		call()
	}()
	select {
	case <-done:
	case <-time.After(cleanupTimeout / 2):
		t.Fatal("the call waited for a best-effort deletion")
	}
}

func TestCompleteAuthorizationFailureDoesNotWaitForTheCleanup(t *testing.T) {
	f := startedFixture(t)
	f.mock.readStatus = http.StatusServiceUnavailable
	f.mock.holdDelete = make(chan struct{})
	release := sync.OnceFunc(func() { close(f.mock.holdDelete) })
	t.Cleanup(release)

	var err error
	returnsPromptly(t, func() { _, err = f.service.CompleteAuthorization(context.Background(), callbackState) })
	if !errors.Is(err, ErrBankUnavailable) {
		t.Fatalf("err = %v", err)
	}
	release()
	if got := f.deletes(); len(got) != 1 || got[0] != "DELETE /api/v2/requisitions/req-1/" {
		t.Fatalf("deletes = %v", got)
	}
}

func TestCompleteAuthorizationRenewalDoesNotWaitForTheSupersededDeletion(t *testing.T) {
	f := newAuthFixture(t, "https://connector.example.com")
	connectionID, _ := f.seedConnection(t, "req-old", "old-acc")
	f.mock.holdDelete = make(chan struct{})
	release := sync.OnceFunc(func() { close(f.mock.holdDelete) })
	t.Cleanup(release)

	var err error
	returnsPromptly(t, func() { _, err = f.renew(t, connectionID) })
	if err != nil {
		t.Fatal(err)
	}
	release()
	if got := f.deletes(); len(got) != 1 || got[0] != "DELETE /api/v2/requisitions/req-old/" {
		t.Fatalf("deletes = %v", got)
	}
}
