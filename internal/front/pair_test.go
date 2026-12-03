package front

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/pairing"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
)

// pairVault answers pairing requests with a fixed kind, and checks that the route never starts a
// vault process.
type pairVault struct {
	t      *testing.T
	answer link.Message
	calls  atomic.Int32
}

func (v *pairVault) Call(_ context.Context, m link.Message, start bool) (link.Message, error) {
	if start || m.Kind != pairing.KindComplete {
		v.t.Errorf("pairing called the vault process with start %v, kind %q", start, m.Kind)
	}
	v.calls.Add(1)
	return v.answer, nil
}

// countingBody counts the bytes read from a request body.
type countingBody struct {
	r    io.Reader
	read *atomic.Int64
}

func (b countingBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.read.Add(int64(n))
	return n, err
}

func (countingBody) Close() error { return nil }

// pairingFailures is the limit of spec/api.md, section 6 (pairingFailures; limits imports
// front, so its counter can't be used here).
const pairingFailures = 10

// failures is a minute's count of failures per client, as limits.Counter keeps it.
type failures struct {
	mu sync.Mutex
	n  map[string]int
}

func (f *failures) Blocked(key string) (bool, time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n[key] >= pairingFailures, 30 * time.Second
}

func (f *failures) Add(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n == nil {
		f.n = map[string]int{}
	}
	f.n[key]++
}

func pairServer(t *testing.T, v *pairVault) (*Pairing, http.Handler) {
	t.Helper()
	p := &Pairing{Vault: v, Failures: &failures{}}
	routes := Routes()
	SetBefore(routes, http.MethodPost, "/v1/pair/complete", p.Before)
	SetHandler(routes, http.MethodPost, "/v1/pair/complete", p.Handler())
	return p, PhoneHandler(settings(t, Caddy), routes, nil, nil)
}

func postPair(h http.Handler, client, body string, read *atomic.Int64) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/pair/complete", nil)
	r.Body = countingBody{r: strings.NewReader(body), read: read}
	r.ContentLength = int64(len(body))
	r.Host = "bridge.example.com"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Forwarded-For", client)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// While no pairing is open the route answers 404 pairing_not_open and reads no byte of the body; while
// one is open, the body goes to the vault process.
func TestPairRouteClosedReadsNoBody(t *testing.T) {
	t.Parallel()
	v := &pairVault{t: t, answer: link.Message{Kind: pairing.KindAnswer, Body: []byte(`{"signed":1}`)}}
	p, h := pairServer(t, v)
	var read atomic.Int64
	w := postPair(h, "192.0.2.1", `{"confirmation_mac":"x"}`, &read)
	if w.Code != 404 || !strings.Contains(w.Body.String(), "pairing_not_open") || read.Load() != 0 || v.calls.Load() != 0 {
		t.Fatalf("closed: %d %q, %d bytes read, %d calls", w.Code, w.Body, read.Load(), v.calls.Load())
	}
	// Control: open, the same request is read and passed on.
	p.OnMessage(link.Message{Kind: pairing.KindOpened})
	w = postPair(h, "192.0.2.1", `{"confirmation_mac":"x"}`, &read)
	if w.Code != 200 || w.Body.String() != `{"signed":1}` || read.Load() == 0 || v.calls.Load() != 1 {
		t.Fatalf("open: %d %q, %d bytes read", w.Code, w.Body, read.Load())
	}
	// The vault process closes it, or ends: closed again.
	p.OnMessage(link.Message{Kind: pairing.KindClosed})
	if w := postPair(h, "192.0.2.1", "{}", &read); w.Code != 404 {
		t.Fatalf("after closed: %d", w.Code)
	}
	p.OnMessage(link.Message{Kind: pairing.KindOpened})
	p.VaultEnded()
	if w := postPair(h, "192.0.2.1", "{}", &read); w.Code != 404 {
		t.Fatalf("after the process ended: %d", w.Code)
	}
}

// Each answer of the vault process has its status; refused requests count against the client, and
// the eleventh failure in a minute is refused before the vault process sees it, while another client
// still gets through.
func TestPairRouteAnswersAndLimit(t *testing.T) {
	t.Parallel()
	for kind, want := range map[string]int{
		pairing.KindNotOpen: 404, pairing.KindInvalid: 400, pairing.KindRefused: 401, vaultproc.KindBusy: 409,
		pairing.KindNoRoom: 507, vaultproc.KindError: 500,
	} {
		v := &pairVault{t: t, answer: link.Message{Kind: kind}}
		p, h := pairServer(t, v)
		p.OnMessage(link.Message{Kind: pairing.KindOpened})
		if w := postPair(h, "192.0.2.1", "{}", new(atomic.Int64)); w.Code != want {
			t.Fatalf("%s: %d, want %d", kind, w.Code, want)
		}
	}

	v := &pairVault{t: t, answer: link.Message{Kind: pairing.KindRefused}}
	p, h := pairServer(t, v)
	p.OnMessage(link.Message{Kind: pairing.KindOpened})
	for i := range pairingFailures {
		if w := postPair(h, "192.0.2.1", "{}", new(atomic.Int64)); w.Code != 401 {
			t.Fatalf("failure %d: %d", i+1, w.Code)
		}
	}
	w := postPair(h, "192.0.2.1", "{}", new(atomic.Int64))
	if w.Code != 429 || w.Header().Get("Retry-After") == "" || v.calls.Load() != pairingFailures {
		t.Fatalf("eleventh: %d, Retry-After %q, %d calls", w.Code, w.Header().Get("Retry-After"), v.calls.Load())
	}
	// Control: another client is not slowed.
	if w := postPair(h, "198.51.100.7", "{}", new(atomic.Int64)); w.Code != 401 {
		t.Fatalf("another client: %d", w.Code)
	}
	// A busy answer is not a failure.
	v2 := &pairVault{t: t, answer: link.Message{Kind: vaultproc.KindBusy}}
	p2, h2 := pairServer(t, v2)
	p2.OnMessage(link.Message{Kind: pairing.KindOpened})
	for range pairingFailures + 1 {
		if w := postPair(h2, "192.0.2.1", "{}", new(atomic.Int64)); w.Code != 409 {
			t.Fatalf("busy: %d", w.Code)
		}
	}
}
