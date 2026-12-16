package front

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
)

// heldCaller records what front passes on, and blocks each call until released.
type heldCaller struct {
	mu      sync.Mutex
	got     []link.Callback
	starts  []bool
	release chan struct{}
	err     error
}

func (c *heldCaller) Call(_ context.Context, m link.Message, start bool) (link.Message, error) {
	<-c.release
	cb, err := link.DecodeCallback(m.Body)
	if m.Kind != link.KindBankCallback || err != nil {
		panic("front passed something else on")
	}
	c.mu.Lock()
	c.got, c.starts = append(c.got, cb), append(c.starts, start)
	c.mu.Unlock()
	return link.Message{Kind: link.KindBankCallback}, c.err
}

func callbackServer(t *testing.T, caller Caller, logs *bytes.Buffer) (http.Handler, *Callbacks) {
	t.Helper()
	cbs := &Callbacks{Vault: caller, Log: log.New(logs, "", 0)}
	routes := Routes()
	SetHandler(routes, http.MethodGet, "/eb/callback", cbs.Handler(link.CallbackEnableBanking))
	SetHandler(routes, http.MethodGet, "/gc/callback/{state}", cbs.Handler(link.CallbackGoCardless))
	s := Settings{Profile: Caddy, PhoneHost: "bridge.example.com", AdminHost: "bridge-admin.example.com"}
	return PhoneHandler(s, routes, nil, nil), cbs
}

func getCallback(h http.Handler, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	req.Host = "bridge.example.com"
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// A flood of callbacks starts at most MaxForwarding trips to the vault process at once; each still
// gets its page. Once the trips end, the next callback goes through again.
func TestCallbacksForwardedAtOnceAreBounded(t *testing.T) {
	var logs bytes.Buffer
	caller := &heldCaller{release: make(chan struct{})}
	h, cbs := callbackServer(t, caller, &logs)
	for i := range MaxForwarding + 5 {
		if rec := getCallback(h, fmt.Sprintf("/eb/callback?state=STATE-%d&code=CODE", i)); rec.Code != http.StatusOK {
			t.Fatalf("callback %d: %d", i, rec.Code)
		}
	}
	close(caller.release)
	cbs.Wait()
	if n := len(caller.got); n != MaxForwarding {
		t.Fatalf("%d callbacks passed on, want %d", n, MaxForwarding)
	}
	if strings.Count(logs.String(), "dropped") != 5 || strings.Contains(logs.String(), "STATE-") {
		t.Fatalf("log %q", logs.String())
	}
	getCallback(h, "/eb/callback?state=STATE-LAST&code=CODE")
	cbs.Wait()
	if n := len(caller.got); n != MaxForwarding+1 {
		t.Fatalf("after the flood: %d passed on", n)
	}
}

func TestCallbackAnswersAtOnceAndPassesTheStateOn(t *testing.T) {
	var logs bytes.Buffer
	caller := &heldCaller{release: make(chan struct{})}
	h, cbs := callbackServer(t, caller, &logs)

	// The vault process takes its time; the browser has its page already.
	rec := getCallback(h, "/eb/callback?state=STATE-1&code=CODE-1")
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), CallbackPage) {
		t.Fatalf("page: %d %q", rec.Code, rec.Body.String())
	}
	sum := sha256.Sum256([]byte(callbackStyle))
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "style-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") ||
		!strings.HasPrefix(csp, "default-src 'none'") {
		t.Fatalf("CSP: %q", csp)
	}
	for _, k := range []string{"Cache-Control", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy", "X-Frame-Options",
		"Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy"} {
		if rec.Header().Get(k) == "" {
			t.Errorf("missing %s", k)
		}
	}
	page := string(CallbackPage)
	for _, never := range []string{"/ui", "8788", "bridge-admin", "<a ", "<script", "STATE-1", "CODE-1"} {
		if strings.Contains(page, never) {
			t.Errorf("the page holds %q", never)
		}
	}
	close(caller.release)
	cbs.Wait()
	if len(caller.got) != 1 || caller.got[0] != (link.Callback{Provider: link.CallbackEnableBanking, State: "STATE-1", Code: "CODE-1"}) || caller.starts[0] {
		t.Fatalf("passed on: %+v, start %v", caller.got, caller.starts)
	}

	// GoCardless's state is its path; the query it adds is not read.
	_ = getCallback(h, "/gc/callback/STATE-2?ref=STATE-2&code=X")
	cbs.Wait()
	if len(caller.got) != 2 || caller.got[1] != (link.Callback{Provider: link.CallbackGoCardless, State: "STATE-2"}) {
		t.Fatalf("GoCardless: %+v", caller.got)
	}

	// No state: the same page, nothing passed on.
	if rec := getCallback(h, "/eb/callback?code=CODE-3"); !bytes.Equal(rec.Body.Bytes(), CallbackPage) {
		t.Fatal("a callback without a state got another page")
	}
	cbs.Wait()
	if len(caller.got) != 2 {
		t.Fatal("a callback without a state was passed on")
	}
	if logs.Len() != 0 {
		t.Fatalf("front logged: %q", logs.String())
	}
}

func TestCallbackLogNamesNoStateOrCode(t *testing.T) {
	var logs bytes.Buffer
	caller := &heldCaller{release: make(chan struct{}), err: errors.New("the link broke")}
	close(caller.release)
	h, cbs := callbackServer(t, caller, &logs)
	_ = getCallback(h, "/eb/callback?state=SECRET-STATE&code=SECRET-CODE")
	cbs.Wait()
	if !strings.Contains(logs.String(), "the link broke") {
		t.Fatalf("control: the failure wasn't logged: %q", logs.String())
	}
	if strings.Contains(logs.String(), "SECRET") {
		t.Fatalf("the log holds the callback's values: %q", logs.String())
	}
}
