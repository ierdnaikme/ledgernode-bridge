package pairing

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/phonetest"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/pair"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
)

type fakeFront struct {
	mu      sync.Mutex
	notices []string
	replies map[uint64]link.Message
}

func (f *fakeFront) Notify(kind string, _ []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.notices = append(f.notices, kind)
	return nil
}

func (f *fakeFront) Reply(id uint64, m link.Message) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.replies == nil {
		f.replies = map[uint64]link.Message{}
	}
	f.replies[id] = m
}

func (f *fakeFront) notes() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.notices, ",")
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newQR(t *testing.T) pair.QR {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	return pair.QR{BridgeKey: pub, Origin: "https://bridge.example.com", Secret: secret}
}

// phoneFor is a fake phone's request for a QR.
func phoneFor(t *testing.T, qr pair.QR) []byte {
	t.Helper()
	text, err := qr.Text()
	if err != nil {
		t.Fatal(err)
	}
	ph, err := phonetest.StartPairing(string(text))
	if err != nil {
		t.Fatal(err)
	}
	return ph.Body
}

func setupWindow(t *testing.T) (*Window, *fakeFront, *clock, *vaultproc.Life) {
	t.Helper()
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	life := vaultproc.NewLife(vaultproc.DefaultLimits(), c.now)
	f := &fakeFront{}
	return NewWindow(life, f, c.now), f, c, life
}

// Refused requests don't use the secret up: after a wrong MAC and a malformed body, the phone that saw
// the QR still pairs, and only once.
func TestRefusalsDontUseTheSecret(t *testing.T) {
	w, f, c, _ := setupWindow(t)
	qr := newQR(t)
	good := phoneFor(t, qr)
	other := newQR(t)
	other.BridgeKey = qr.BridgeKey
	wrongMAC := phoneFor(t, other) // a phone that saw another secret

	if a := w.Handle(link.Message{Kind: KindComplete, ID: 1, Body: good}); a.Kind != KindNotOpen {
		t.Fatalf("before open: %q", a.Kind)
	}
	reqs, err := w.Open(qr, c.now().Add(10*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Open(newQR(t), c.now().Add(time.Minute)); err == nil {
		t.Fatal("a second window opened")
	}
	for i := range 20 {
		if a := w.Handle(link.Message{Kind: KindComplete, ID: 2, Body: wrongMAC}); a.Kind != KindRefused {
			t.Fatalf("wrong MAC %d: %q", i, a.Kind)
		}
		if a := w.Handle(link.Message{Kind: KindComplete, ID: 3, Body: []byte(`{"confirmation_mac":"x"}`)}); a.Kind != KindInvalid {
			t.Fatalf("malformed %d: %q", i, a.Kind)
		}
	}
	if a := w.Handle(link.Message{Kind: KindComplete, ID: 4, Body: good}); a.Kind != vaultproc.Later.Kind {
		t.Fatalf("good: %q", a.Kind)
	}
	r := <-reqs
	if string(r.Body) != string(good) {
		t.Fatal("the request's body changed")
	}
	// Used up: the same request again finds no pairing open.
	if a := w.Handle(link.Message{Kind: KindComplete, ID: 5, Body: good}); a.Kind != KindNotOpen {
		t.Fatalf("second use: %q", a.Kind)
	}
	r.Answer(link.Message{Kind: KindAnswer, Body: []byte("signed")})
	r.Answer(link.Message{Kind: vaultproc.KindError})
	if got := f.replies[4]; got.Kind != KindAnswer || string(got.Body) != "signed" || len(f.replies) != 1 {
		t.Fatalf("replies %+v", f.replies)
	}
	if !isZero(qr.Secret) {
		t.Fatal("the secret was not wiped")
	}
	if f.notes() != KindOpened+","+KindClosed {
		t.Fatalf("notices %q", f.notes())
	}
	w.Close()
	if f.notes() != KindOpened+","+KindClosed {
		t.Fatalf("a second close notice: %q", f.notes())
	}
}

func isZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// The secret is good until its time; then the route answers as if no pairing were open.
func TestWindowExpires(t *testing.T) {
	w, _, c, _ := setupWindow(t)
	qr := newQR(t)
	good := phoneFor(t, qr)
	if _, err := w.Open(qr, c.now().Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	c.add(10 * time.Minute)
	if a := w.Handle(link.Message{Kind: KindComplete, Body: good}); a.Kind != KindNotOpen {
		t.Fatalf("after 10 minutes: %q", a.Kind)
	}
	// Control: a window a second younger takes the same kind of request.
	qr2 := newQR(t)
	reqs, err := w.Open(qr2, c.now().Add(10*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	c.add(10*time.Minute - time.Second)
	if a := w.Handle(link.Message{Kind: KindComplete, Body: phoneFor(t, qr2)}); a.Kind != vaultproc.Later.Kind {
		t.Fatalf("before the end: %q", a.Kind)
	}
	(<-reqs).Answer(link.Message{Kind: vaultproc.KindError})
}

// A valid request while a sync runs is told the Bridge is busy, and the secret stays good; while the
// pairing is stored, no sync may begin.
func TestPairingAndSyncsExclude(t *testing.T) {
	w, _, c, life := setupWindow(t)
	// The pair command's own work keeps the process alive, as it does in the vault process.
	cmd, err := life.Begin(vaultproc.KindCommand, "pair")
	if err != nil {
		t.Fatal(err)
	}
	defer cmd.End()
	qr := newQR(t)
	good := phoneFor(t, qr)
	reqs, err := w.Open(qr, c.now().Add(10*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	sync, err := life.Begin(vaultproc.KindSync, "sync")
	if err != nil {
		t.Fatal(err)
	}
	if a := w.Handle(link.Message{Kind: KindComplete, Body: good}); a.Kind != vaultproc.KindBusy {
		t.Fatalf("during a sync: %q", a.Kind)
	}
	sync.End()
	if a := w.Handle(link.Message{Kind: KindComplete, Body: good}); a.Kind != vaultproc.Later.Kind {
		t.Fatalf("after the sync: %q", a.Kind)
	}
	r := <-reqs
	if _, err := life.Begin(vaultproc.KindSync, "sync"); err == nil || !strings.Contains(err.Error(), "pair") {
		t.Fatalf("a sync began while the pairing is stored: %v", err)
	}
	r.Answer(link.Message{Kind: KindAnswer})
	s, err := life.Begin(vaultproc.KindSync, "sync")
	if err != nil {
		t.Fatalf("after the answer: %v", err)
	}
	s.End()
}

// Closing a window with a request that passed but was not taken answers it, and lets syncs in.
func TestCloseAnswersAWaitingRequest(t *testing.T) {
	w, f, c, life := setupWindow(t)
	qr := newQR(t)
	if _, err := w.Open(qr, c.now().Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if a := w.Handle(link.Message{Kind: KindComplete, ID: 7, Body: phoneFor(t, qr)}); a.Kind != vaultproc.Later.Kind {
		t.Fatalf("good: %q", a.Kind)
	}
	w.Close()
	if f.replies[7].Kind != vaultproc.KindError {
		t.Fatalf("reply %+v", f.replies[7])
	}
	if life.SyncsHeld() {
		t.Fatal("syncs are still held")
	}
}
