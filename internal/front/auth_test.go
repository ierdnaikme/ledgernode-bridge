package front

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gatetest"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

func handlerFor(in *gatetest.Installation) http.Handler {
	s := Settings{Profile: Caddy, PhoneHost: "bridge.example.com", AdminHost: "bridge-admin.example.com"}
	routes := Routes()
	for i := range routes {
		if routes[i].Handler == nil {
			routes[i].Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				p := PhoneOf(r)
				_, _ = fmt.Fprintf(w, "%s epoch %d body %q", p.RecipientID, p.Epoch, Body(r)) //nolint:gosec // a test handler; no browser reads it
			})
		}
	}
	return PhoneHandler(s, routes, nil, NewAuth(in.Root, nil))
}

func phoneRequest(method, path, token string, body []byte, headers ...string) *http.Request {
	h := append([]string{xff, "192.0.2.1"}, headers...)
	if token != "" {
		h = append(h, "Authorization", "Bearer "+token)
	}
	var r *http.Request
	if body != nil {
		r = request(method, "bridge.example.com", path, bytes.NewReader(body), h...)
	} else {
		r = request(method, "bridge.example.com", path, nil, h...)
	}
	return r
}

func TestTokenThenMarker(t *testing.T) {
	t.Parallel()
	in := gatetest.New(t)
	h := handlerFor(in)
	// Control: the paired phone's token passes.
	w := serve(h, phoneRequest("GET", "/v1/outbox", in.Token(), nil))
	if w.Code != 200 || !strings.HasPrefix(w.Body.String(), in.RecipientID().String()+" epoch 1") {
		t.Fatalf("the phone: %d %q", w.Code, w.Body.String())
	}
	other := make([]byte, 32)
	_, _ = rand.Read(other)
	for name, r := range map[string]*http.Request{
		"no token":        phoneRequest("GET", "/v1/outbox", "", nil),
		"another token":   phoneRequest("GET", "/v1/outbox", wire.B64(other), nil),
		"lower bearer":    phoneRequest("GET", "/v1/outbox", "", nil, "Authorization", "bearer "+in.Token()),
		"padded":          phoneRequest("GET", "/v1/outbox", "", nil, "Authorization", "Bearer "+in.Token()+"="),
		"short":           phoneRequest("GET", "/v1/outbox", in.Token()[:42], nil),
		"standard base64": phoneRequest("GET", "/v1/outbox", strings.NewReplacer("-", "+", "_", "/").Replace(in.Token())+"x", nil),
		"two spaces":      phoneRequest("GET", "/v1/outbox", "", nil, "Authorization", "Bearer  "+in.Token()),
		"the digest":      phoneRequest("GET", "/v1/outbox", wire.B64(in.Gate().Pairing.TokenSHA256), nil),
	} {
		if w := serve(h, r); w.Code != 401 {
			t.Fatalf("%s: %d", name, w.Code)
		}
	}
	// A revoked phone is refused on its next request.
	in.Revoke()
	expectError(t, serve(h, phoneRequest("GET", "/v1/outbox", in.Token(), nil)), api.Unauthorized)
	expectError(t, serve(h, phoneRequest("GET", "/v1/sync/challenge", in.Token(), nil)), api.Unauthorized)
	// Routes without phone authentication still answer.
	if w := serve(h, phoneRequest("GET", "/healthz", "", nil)); w.Code != 200 {
		t.Fatalf("health: %d", w.Code)
	}
}

func TestNoMarkersDirectoryNoPhone(t *testing.T) {
	t.Parallel()
	in := gatetest.New(t)
	h := handlerFor(in)
	if w := serve(h, phoneRequest("GET", "/v1/outbox", in.Token(), nil)); w.Code != 200 {
		t.Fatalf("control: %d", w.Code)
	}
	if err := os.RemoveAll(in.Root.RevokedDir(in.ConnectorID())); err != nil {
		t.Fatal(err)
	}
	expectError(t, serve(h, phoneRequest("GET", "/v1/outbox", in.Token(), nil)), api.Unauthorized)
}

func TestNoVaultNoPhone(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	root := vaultfs.Root{Data: filepath.Join(dir, "data"), Identity: filepath.Join(dir, "identity")}
	s := Settings{Profile: Caddy, PhoneHost: "bridge.example.com", AdminHost: "bridge-admin.example.com"}
	h := PhoneHandler(s, Routes(), nil, NewAuth(root, nil))
	raw := make([]byte, 32)
	expectError(t, serve(h, phoneRequest("GET", "/v1/outbox", wire.B64(raw), nil)), api.Unauthorized)
}

func TestSignature(t *testing.T) {
	t.Parallel()
	in := gatetest.New(t)
	h := handlerFor(in)
	body := []byte(`{"x":1}`)
	idem := wire.NewUUID().String()
	post := func(path string, b []byte, headers ...string) *httptest.ResponseRecorder {
		return serve(h, phoneRequest("POST", path, in.Token(), b, append([]string{"Content-Type", "application/json"}, headers...)...))
	}
	// Control: both s and n - s verify, on each signed route.
	for _, highS := range []bool{false, true} {
		if w := post("/v1/sync", body, "Idempotency-Key", idem, "X-LNB-Signature", in.Sign(wire.OpSync, idem, body, highS)); w.Code != 200 {
			t.Fatalf("sync, high-S %v: %d %q", highS, w.Code, w.Body.String())
		}
	}
	for op, path := range map[string]string{wire.OpAck: "/v1/outbox/x/ack", wire.OpReject: "/v1/outbox/x/reject"} {
		if w := post(path, body, "X-LNB-Signature", in.Sign(op, "", body, false)); w.Code != 200 || !strings.Contains(w.Body.String(), `{\"x\":1}`) {
			t.Fatalf("%s: %d %q", op, w.Code, w.Body.String())
		}
	}
	good := in.Sign(wire.OpSync, idem, body, false)
	raw, _ := wire.UnB64(good, 64)
	der := derSig(raw)
	for name, w := range map[string]*httptest.ResponseRecorder{
		"no signature":    post("/v1/sync", body, "Idempotency-Key", idem),
		"another body":    post("/v1/sync", []byte(`{"x":2}`), "Idempotency-Key", idem, "X-LNB-Signature", good),
		"another key":     post("/v1/sync", body, "Idempotency-Key", wire.NewUUID().String(), "X-LNB-Signature", good),
		"another op":      post("/v1/outbox/x/ack", body, "X-LNB-Signature", in.Sign(wire.OpSync, "", body, false)),
		"ack's on reject": post("/v1/outbox/x/reject", body, "X-LNB-Signature", in.Sign(wire.OpAck, "", body, false)),
		"DER":             post("/v1/sync", body, "Idempotency-Key", idem, "X-LNB-Signature", wire.B64(der)),
		"padded":          post("/v1/sync", body, "Idempotency-Key", idem, "X-LNB-Signature", good+"="),
		"short":           post("/v1/sync", body, "Idempotency-Key", idem, "X-LNB-Signature", good[:85]),
	} {
		if w.Code != 401 {
			t.Fatalf("%s: %d", name, w.Code)
		}
		expectError(t, w, api.Unauthorized)
	}
	// The order: token, marker, signature, then the body's form.
	expectError(t, serve(h, phoneRequest("POST", "/v1/sync", "", body, "Content-Type", "text/plain")), api.Unauthorized)
	expectError(t, serve(h, phoneRequest("POST", "/v1/sync", in.Token(), body, "Content-Type", "text/plain", "Idempotency-Key", idem)), api.Unauthorized)
	w := serve(h, phoneRequest("POST", "/v1/sync", in.Token(), body, "Content-Type", "text/plain", "Idempotency-Key", idem, "X-LNB-Signature", good))
	expectError(t, w, api.InvalidRequest)
	expectError(t, post("/v1/sync", make([]byte, 8<<10+1), "Idempotency-Key", idem, "X-LNB-Signature", good), api.PayloadTooLarge)
}

func derSig(raw []byte) []byte {
	enc := func(b []byte) []byte {
		b = bytes.TrimLeft(b, "\x00")
		if len(b) == 0 || b[0]&0x80 != 0 {
			b = append([]byte{0}, b...)
		}
		return append([]byte{2, byte(len(b))}, b...) //nolint:gosec // at most 33 bytes
	}
	r, s := enc(raw[:32]), enc(raw[32:])
	return append([]byte{0x30, byte(len(r) + len(s))}, append(r, s...)...) //nolint:gosec // at most 70 bytes
}

// A new gate (pairing again gives a new token) is read on the next request.
func TestGateReadAgainWhenItChanges(t *testing.T) {
	t.Parallel()
	in := gatetest.New(t)
	h := handlerFor(in)
	old := in.Token()
	if w := serve(h, phoneRequest("GET", "/v1/outbox", old, nil)); w.Code != 200 {
		t.Fatalf("before: %d", w.Code)
	}
	// In place, in the same generation: a gate repaired at open.
	in.NewToken()
	in.Republish()
	expectError(t, serve(h, phoneRequest("GET", "/v1/outbox", old, nil)), api.Unauthorized)
	if w := serve(h, phoneRequest("GET", "/v1/outbox", in.Token(), nil)); w.Code != 200 {
		t.Fatalf("the new token: %d", w.Code)
	}
	// In a new generation, after a flip.
	old = in.Token()
	in.NewToken()
	in.Rotate()
	in.Flip()
	expectError(t, serve(h, phoneRequest("GET", "/v1/outbox", old, nil)), api.Unauthorized)
	if w := serve(h, phoneRequest("GET", "/v1/outbox", in.Token(), nil)); w.Code != 200 || !strings.Contains(w.Body.String(), "epoch 2") {
		t.Fatalf("after the flip: %d %q", w.Code, w.Body.String())
	}
}

// Rotations flip the pointer and delete the old generation while requests read it: a phone that stays
// paired is never refused. Each read waits after the pointer longer than a flip takes (the directory sync between the flip and the delete is slow on macOS), so flips fall there.
func TestFlipDuringReadsNeverRefusesThePhone(t *testing.T) {
	t.Parallel()
	in := gatetest.New(t)
	s := Settings{Profile: Caddy, PhoneHost: "bridge.example.com", AdminHost: "bridge-admin.example.com"}
	routes := Routes()
	for i := range routes {
		routes[i].Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	}
	auth := NewAuth(in.Root, nil)
	auth.between = func() { time.Sleep(25 * time.Millisecond) }
	h := PhoneHandler(s, routes, nil, auth)

	stop := make(chan struct{})
	var flips atomic.Int64
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			in.Rotate()
			in.Flip()
			flips.Add(1)
		}
	})
	// Control: a reader that reads the pointer, waits the same moment, and reads the gate once.
	var naiveMisses atomic.Int64
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			p, err := in.Root.ReadPointer()
			if err != nil {
				continue
			}
			time.Sleep(25 * time.Millisecond)
			if _, err := gate.ReadFile(in.Root, p.Current); err != nil {
				naiveMisses.Add(1)
			}
		}
	})
	var refused []int
	deadline := time.Now().Add(20 * time.Second)
	requests := 0
	for ; requests < 150 || (naiveMisses.Load() < 3 && time.Now().Before(deadline)); requests++ {
		if w := serve(h, phoneRequest("GET", "/v1/outbox", in.Token(), nil)); w.Code != 200 {
			refused = append(refused, w.Code)
		}
	}
	close(stop)
	wg.Wait()
	t.Logf("%d requests during %d flips; the one-shot reader missed the gate %d times", requests, flips.Load(), naiveMisses.Load())
	if len(refused) > 0 {
		t.Fatalf("%d of %d requests refused: %v", len(refused), requests, refused[:min(len(refused), 10)])
	}
	if naiveMisses.Load() == 0 {
		t.Fatal("no flip fell between a pointer read and a gate read: the test proved nothing")
	}
}

type fakeVault struct {
	answer link.Message
	err    error
	got    []link.Message
}

func (f *fakeVault) Call(_ context.Context, m link.Message, start bool) (link.Message, error) {
	if !start {
		return link.Message{}, errors.New("the challenge route must start a waiting process")
	}
	f.got = append(f.got, m)
	return f.answer, f.err
}

func TestChallengeRoute(t *testing.T) {
	t.Parallel()
	in := gatetest.New(t)
	s := Settings{Profile: Caddy, PhoneHost: "bridge.example.com", AdminHost: "bridge-admin.example.com"}
	for name, c := range map[string]struct {
		v      *fakeVault
		status int
		body   string
	}{
		"answered":     {&fakeVault{answer: link.Message{Kind: vaultproc.KindChallenge, Body: []byte(`{"signed":1}`)}}, 200, `{"signed":1}`},
		"pairing gone": {&fakeVault{answer: link.Message{Kind: vaultproc.KindUnauthorized}}, 401, string(api.Unauthorized.Body())},
		"refused":      {&fakeVault{answer: link.Message{Kind: vaultproc.KindError, Body: []byte("no gate")}}, 503, string(api.Unavailable.Body())},
		"no process":   {&fakeVault{err: errors.New("can't start")}, 503, string(api.Unavailable.Body())},
	} {
		routes := Routes()
		SetHandler(routes, http.MethodGet, "/v1/sync/challenge", ChallengeHandler(c.v, nil))
		h := PhoneHandler(s, routes, nil, NewAuth(in.Root, nil))
		w := serve(h, phoneRequest("GET", "/v1/sync/challenge", in.Token(), nil))
		if w.Code != c.status || w.Body.String() != c.body || w.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("%s: %d %q", name, w.Code, w.Body.String())
		}
		if len(c.v.got) != 1 || string(c.v.got[0].Body) != string(in.RecipientID().Bytes()) {
			t.Fatalf("%s: front asked %+v", name, c.v.got)
		}
		// A request that fails authentication never reaches the vault process.
		expectError(t, serve(h, phoneRequest("GET", "/v1/sync/challenge", "", nil)), api.Unauthorized)
		if len(c.v.got) != 1 {
			t.Fatalf("%s: an unauthenticated read reached the vault process", name)
		}
	}
}
