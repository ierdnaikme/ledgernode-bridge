package api

import (
	"errors"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/vectors"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

func strs(t *testing.T, d any, path ...any) []string {
	t.Helper()
	l := vectors.Get(t, d, path...).([]any)
	out := make([]string, len(l))
	for i, e := range l {
		out[i] = e.(string)
	}
	return out
}

func TestVocabulary(t *testing.T) {
	d := vectors.Load(t, "sync-v1.json")
	v := vectors.Get(t, d, "vocabulary")
	check := func(name string, got []string) {
		want := strs(t, v, name)
		if len(got) != len(want) {
			t.Fatalf("%s: %d entries, want %d", name, len(got), len(want))
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("%s[%d] = %s, want %s", name, i, got[i], want[i])
			}
		}
	}
	conv := func(n int, f func(int) string) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = f(i)
		}
		return out
	}
	check("state", conv(len(States), func(i int) string { return string(States[i]) }))
	check("failure_class", conv(len(Classes), func(i int) string { return string(Classes[i]) }))
	check("action", conv(len(Actions), func(i int) string { return string(Actions[i]) }))
	check("precedence", conv(len(Precedence), func(i int) string { return string(Precedence[i]) }))
	check("warning_classes", conv(len(WarningClasses), func(i int) string { return string(WarningClasses[i]) }))
	for class, action := range vectors.Get(t, v, "action_for").(vectors.Doc) {
		if string(ActionFor(Class(class))) != action.(string) {
			t.Errorf("action for %s", class)
		}
	}
	for _, s := range vectors.L(t, v, "selections") {
		var seen []Class
		for _, c := range s["seen"].([]any) {
			seen = append(seen, Class(c.(string)))
		}
		if string(Select(seen)) != s["selected"].(string) {
			t.Errorf("select %v", seen)
		}
	}
}

func TestStatuses(t *testing.T) {
	d := vectors.Load(t, "sync-v1.json")
	for _, s := range vectors.L(t, d, "statuses") {
		st, err := ParseStatus([]byte(s["body"].(string)))
		if err != nil {
			t.Fatalf("%s: %v", s["name"], err)
		}
		b, err := st.Body()
		if err != nil || string(b) != s["body"].(string) {
			t.Errorf("%s: written differently (%v)", s["name"], err)
		}
	}
	rej := vectors.L(t, d, "status_rejections")
	if len(rej) != 8 {
		t.Fatalf("%d status rejections", len(rej))
	}
	for _, r := range rej {
		if _, err := ParseStatus([]byte(r["body"].(string))); !errors.Is(err, ErrStatusInvalid) {
			t.Errorf("%s accepted", r["name"])
		}
	}
	if b := AcceptedBody(mustUUID(t, "6a6b6c6d-6e6f-4071-b273-747576777879"), mustTime(t, "2026-12-02T12:12:30Z")); string(b) != vectors.S(t, d, "accepted") {
		t.Fatalf("accepted body differs: %s", b)
	}
}

// Every combination the table forbids is refused, and every one it allows is written.
func TestEveryCombination(t *testing.T) {
	job := wire.NewUUID()
	at := mustTime(t, "2026-12-02T12:03:00Z")
	for _, state := range States {
		for _, class := range Classes {
			s := Status{JobID: job, State: state, Class: class}
			if state.Terminal() {
				s.TerminalAt = at
			}
			if state == DeliveryReady {
				s.DeliveryID = wire.NewUUID()
			}
			_, err := s.Body()
			if Allowed(state, class) != (err == nil) {
				t.Errorf("%s with %s: %v", state, class, err)
			}
		}
	}
	bad := Status{JobID: job, State: NoChanges, Class: None, TerminalAt: at, DeliveryID: wire.NewUUID()}
	if _, err := bad.Body(); err == nil {
		t.Error("a delivery on no_changes was written")
	}
}

func TestErrorCodes(t *testing.T) {
	d := vectors.Load(t, "sync-v1.json")
	errs := vectors.L(t, d, "errors")
	if len(errs) != len(Codes) {
		t.Fatalf("%d codes, want %d", len(Codes), len(errs))
	}
	for i, e := range errs {
		c := Codes[i]
		if string(c) != e["code"].(string) || c.Status() != int(e["status"].(float64)) || string(c.Body()) != e["body"].(string) {
			t.Errorf("%s differs", e["code"])
		}
	}
}

func mustUUID(t *testing.T, s string) wire.UUID {
	t.Helper()
	u, err := wire.ParseUUID(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func mustTime(t *testing.T, s string) (at time.Time) {
	t.Helper()
	at, err := wire.ParseTime(s)
	if err != nil {
		t.Fatal(err)
	}
	return at
}
