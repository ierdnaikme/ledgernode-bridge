package front

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"math/big"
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
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// installation is a vault on disk as front sees it: a gate with one paired phone, and the markers'
// directory. No database: front never opens one.
type installation struct {
	t       *testing.T
	root    vaultfs.Root
	g       *gate.Gate
	gen     vaultfs.Generation
	token   string
	signing *ecdsa.PrivateKey
}

func gateSlot(t *testing.T, conn wire.UUID, kind unlock.Kind, recipient wire.UUID, root []byte) gate.Slot {
	t.Helper()
	cred := make([]byte, 32)
	_, _ = rand.Read(cred)
	id := wire.NewUUID()
	s, err := unlock.DeriveSlot(cred, conn, kind, id)
	if err != nil {
		t.Fatal(err)
	}
	w, err := unlock.Wrap(rand.Reader, root, s.Public, unlock.WrapperAAD(conn, recipient, kind, id, 1))
	if err != nil {
		t.Fatal(err)
	}
	out := gate.Slot{Kind: kind, ID: id, RecipientID: recipient, PublicKey: s.Public, Wrapper: w}
	if kind == unlock.KindPassphrase {
		a := unlock.NewArgon2(bytes.Repeat([]byte{3}, 16))
		out.Argon2 = &a
	}
	return out
}

func newInstallation(t *testing.T) *installation {
	t.Helper()
	dir := t.TempDir()
	in := &installation{t: t, root: vaultfs.Root{Data: filepath.Join(dir, "data"), Identity: filepath.Join(dir, "identity")}}
	if err := in.root.MakeDirs(); err != nil {
		t.Fatal(err)
	}
	conn, recipient := wire.NewUUID(), wire.NewUUID()
	rootKey := make([]byte, 32)
	_, _ = rand.Read(rootKey)
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	in.signing = k
	in.g = &gate.Gate{ConnectorID: conn, Epoch: 1,
		Slots:   []gate.Slot{gateSlot(t, conn, unlock.KindPassphrase, wire.UUID{}, rootKey), gateSlot(t, conn, unlock.KindDevice, recipient, rootKey)},
		Pairing: &gate.Pairing{RecipientID: recipient, SigningKey: pub, RecipientKeyID: wire.SHA256([]byte("recipient key"))},
	}
	in.newToken()
	in.publish()
	if err := markers.MakeDir(in.root, conn, nil); err != nil {
		t.Fatal(err)
	}
	return in
}

// newToken gives the pairing a new token, as pairing again would.
func (in *installation) newToken() {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	in.token = wire.B64(raw)
	in.g.Pairing.TokenSHA256 = wire.SHA256(raw)
}

// publish writes the gate into a new generation, flips the pointer to it and deletes the old one, as a
// rotation does.
func (in *installation) publish() {
	in.t.Helper()
	gen := vaultfs.NewGeneration()
	if err := os.Mkdir(in.root.GenerationDir(gen), vaultfs.DirMode); err != nil {
		in.t.Fatal(err)
	}
	if err := gate.Publish(in.root, gen, in.g); err != nil {
		in.t.Fatal(err)
	}
	if err := in.root.WritePointer(vaultfs.Pointer{Current: gen}); err != nil {
		in.t.Fatal(err)
	}
	if in.gen != "" {
		if err := os.RemoveAll(in.root.GenerationDir(in.gen)); err != nil {
			in.t.Fatal(err)
		}
	}
	in.gen = gen
}

// sign makes the phone's signature, with the high-S form when asked.
func (in *installation) sign(op, idem string, body []byte, highS bool) string {
	msg := wire.PhoneMessage(op, in.g.ConnectorID.String(), in.g.Pairing.RecipientID.String(), idem, body)
	h := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, in.signing, h[:])
	if err != nil {
		in.t.Fatal(err)
	}
	n := elliptic.P256().Params().N
	half := new(big.Int).Rsh(n, 1)
	if (s.Cmp(half) > 0) != highS {
		s.Sub(n, s)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return wire.B64(sig)
}

func (in *installation) handler() http.Handler {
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
	return PhoneHandler(s, routes, nil, NewAuth(in.root, nil))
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
	in := newInstallation(t)
	h := in.handler()
	// Control: the paired phone's token passes.
	w := serve(h, phoneRequest("GET", "/v1/outbox", in.token, nil))
	if w.Code != 200 || !strings.HasPrefix(w.Body.String(), in.g.Pairing.RecipientID.String()+" epoch 1") {
		t.Fatalf("the phone: %d %q", w.Code, w.Body.String())
	}
	other := make([]byte, 32)
	_, _ = rand.Read(other)
	for name, r := range map[string]*http.Request{
		"no token":        phoneRequest("GET", "/v1/outbox", "", nil),
		"another token":   phoneRequest("GET", "/v1/outbox", wire.B64(other), nil),
		"lower bearer":    phoneRequest("GET", "/v1/outbox", "", nil, "Authorization", "bearer "+in.token),
		"padded":          phoneRequest("GET", "/v1/outbox", "", nil, "Authorization", "Bearer "+in.token+"="),
		"short":           phoneRequest("GET", "/v1/outbox", in.token[:42], nil),
		"standard base64": phoneRequest("GET", "/v1/outbox", strings.NewReplacer("-", "+", "_", "/").Replace(in.token)+"x", nil),
		"two spaces":      phoneRequest("GET", "/v1/outbox", "", nil, "Authorization", "Bearer  "+in.token),
		"the digest":      phoneRequest("GET", "/v1/outbox", wire.B64(in.g.Pairing.TokenSHA256), nil),
	} {
		if w := serve(h, r); w.Code != 401 {
			t.Fatalf("%s: %d", name, w.Code)
		}
	}
	// A revoked phone is refused on its next request.
	if err := markers.Write(in.root, in.g.ConnectorID, in.g.Pairing.RecipientID); err != nil {
		t.Fatal(err)
	}
	expectError(t, serve(h, phoneRequest("GET", "/v1/outbox", in.token, nil)), api.Unauthorized)
	expectError(t, serve(h, phoneRequest("GET", "/v1/sync/challenge", in.token, nil)), api.Unauthorized)
	// Routes without phone authentication still answer.
	if w := serve(h, phoneRequest("GET", "/healthz", "", nil)); w.Code != 200 {
		t.Fatalf("health: %d", w.Code)
	}
}

func TestNoMarkersDirectoryNoPhone(t *testing.T) {
	t.Parallel()
	in := newInstallation(t)
	h := in.handler()
	if w := serve(h, phoneRequest("GET", "/v1/outbox", in.token, nil)); w.Code != 200 {
		t.Fatalf("control: %d", w.Code)
	}
	if err := os.RemoveAll(in.root.RevokedDir(in.g.ConnectorID)); err != nil {
		t.Fatal(err)
	}
	expectError(t, serve(h, phoneRequest("GET", "/v1/outbox", in.token, nil)), api.Unauthorized)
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
	in := newInstallation(t)
	h := in.handler()
	body := []byte(`{"x":1}`)
	idem := wire.NewUUID().String()
	post := func(path string, b []byte, headers ...string) *httptest.ResponseRecorder {
		return serve(h, phoneRequest("POST", path, in.token, b, append([]string{"Content-Type", "application/json"}, headers...)...))
	}
	// Control: both s and n - s verify, on each signed route.
	for _, highS := range []bool{false, true} {
		if w := post("/v1/sync", body, "Idempotency-Key", idem, "X-LNB-Signature", in.sign(wire.OpSync, idem, body, highS)); w.Code != 200 {
			t.Fatalf("sync, high-S %v: %d %q", highS, w.Code, w.Body.String())
		}
	}
	for op, path := range map[string]string{wire.OpAck: "/v1/outbox/x/ack", wire.OpReject: "/v1/outbox/x/reject"} {
		if w := post(path, body, "X-LNB-Signature", in.sign(op, "", body, false)); w.Code != 200 || !strings.Contains(w.Body.String(), `{\"x\":1}`) {
			t.Fatalf("%s: %d %q", op, w.Code, w.Body.String())
		}
	}
	good := in.sign(wire.OpSync, idem, body, false)
	raw, _ := wire.UnB64(good, 64)
	der := derSig(raw)
	for name, w := range map[string]*httptest.ResponseRecorder{
		"no signature":    post("/v1/sync", body, "Idempotency-Key", idem),
		"another body":    post("/v1/sync", []byte(`{"x":2}`), "Idempotency-Key", idem, "X-LNB-Signature", good),
		"another key":     post("/v1/sync", body, "Idempotency-Key", wire.NewUUID().String(), "X-LNB-Signature", good),
		"another op":      post("/v1/outbox/x/ack", body, "X-LNB-Signature", in.sign(wire.OpSync, "", body, false)),
		"ack's on reject": post("/v1/outbox/x/reject", body, "X-LNB-Signature", in.sign(wire.OpAck, "", body, false)),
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
	expectError(t, serve(h, phoneRequest("POST", "/v1/sync", in.token, body, "Content-Type", "text/plain", "Idempotency-Key", idem)), api.Unauthorized)
	w := serve(h, phoneRequest("POST", "/v1/sync", in.token, body, "Content-Type", "text/plain", "Idempotency-Key", idem, "X-LNB-Signature", good))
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
	in := newInstallation(t)
	h := in.handler()
	old := in.token
	if w := serve(h, phoneRequest("GET", "/v1/outbox", old, nil)); w.Code != 200 {
		t.Fatalf("before: %d", w.Code)
	}
	// In place, in the same generation: a gate repaired at open.
	in.newToken()
	if err := gate.Publish(in.root, in.gen, in.g); err != nil {
		t.Fatal(err)
	}
	expectError(t, serve(h, phoneRequest("GET", "/v1/outbox", old, nil)), api.Unauthorized)
	if w := serve(h, phoneRequest("GET", "/v1/outbox", in.token, nil)); w.Code != 200 {
		t.Fatalf("the new token: %d", w.Code)
	}
	// In a new generation, after a flip.
	old = in.token
	in.newToken()
	in.g.Epoch++
	in.publish()
	expectError(t, serve(h, phoneRequest("GET", "/v1/outbox", old, nil)), api.Unauthorized)
	if w := serve(h, phoneRequest("GET", "/v1/outbox", in.token, nil)); w.Code != 200 || !strings.Contains(w.Body.String(), "epoch 2") {
		t.Fatalf("after the flip: %d %q", w.Code, w.Body.String())
	}
}

// Rotations flip the pointer and delete the old generation while requests read it: a phone that stays
// paired is never refused. Each read waits after the pointer longer than a flip takes (the directory sync between the flip and the delete is slow on macOS), so flips fall there.
func TestFlipDuringReadsNeverRefusesThePhone(t *testing.T) {
	t.Parallel()
	in := newInstallation(t)
	s := Settings{Profile: Caddy, PhoneHost: "bridge.example.com", AdminHost: "bridge-admin.example.com"}
	routes := Routes()
	for i := range routes {
		routes[i].Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	}
	auth := NewAuth(in.root, nil)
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
			in.g.Epoch++
			in.publish()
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
			p, err := in.root.ReadPointer()
			if err != nil {
				continue
			}
			time.Sleep(25 * time.Millisecond)
			if _, err := gate.ReadFile(in.root, p.Current); err != nil {
				naiveMisses.Add(1)
			}
		}
	})
	var refused []int
	deadline := time.Now().Add(20 * time.Second)
	requests := 0
	for ; requests < 150 || (naiveMisses.Load() < 3 && time.Now().Before(deadline)); requests++ {
		if w := serve(h, phoneRequest("GET", "/v1/outbox", in.token, nil)); w.Code != 200 {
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
