package vaultproc

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/gatetest"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// openChallenge checks a challenge answer as the phone does first (the signed document, then the
// document inside, which keeps ln-unseal's frozen member order rather than the canonical one) and
// returns the challenge's members as text.
func openChallenge(t *testing.T, in *gatetest.Installation, signed []byte) map[string]string {
	t.Helper()
	key, err := vault.LoadBridgeKey(in.Root)
	if err != nil {
		t.Fatal(err)
	}
	inner, _, err := wire.OpenSigned(key.Public().(ed25519.PublicKey), signed, unlock.KindChallenge)
	if err != nil {
		t.Fatalf("the answer's signature: %v", err)
	}
	s, _ := inner.Str("challenge")
	doc, err := wire.UnB64Any(s)
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(bytes.NewReader(doc))
	d.UseNumber()
	var m map[string]any
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for k, v := range m {
		out[k] = fmt.Sprint(v)
	}
	return out
}

func TestChallengeFromTheGate(t *testing.T) {
	t.Parallel()
	in := gatetest.New(t)
	life := NewLife(DefaultLimits(), nil)
	c := NewChallenges(in.Root, life, nil)
	a, err := c.Challenge(in.RecipientID())
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.Challenge(in.RecipientID())
	if err != nil || string(a) != string(b) {
		t.Fatalf("two reads differ: %v", err)
	}
	o := openChallenge(t, in, a)
	g := in.Gate()
	dev := g.SlotOf(unlock.KindDevice)
	for k, want := range map[string]string{"connector_id": g.ConnectorID.String(), "recipient_id": g.Pairing.RecipientID.String(),
		"unlock_slot_id": dev.ID.String(), "storage_key_epoch": "1"} {
		if got := o[k]; got != want {
			t.Fatalf("%s: %q, want %q", k, got, want)
		}
	}
	exp := o["expires_at"]
	if e, err := wire.ParseTime(exp); err != nil || time.Until(e) > 90*time.Second || time.Until(e) < 85*time.Second {
		t.Fatalf("expires_at %s", exp)
	}
	// Holding it is not work: a waiting process that holds it is still waiting.
	if life.Running(KindSync)+life.Running(KindAdmin)+life.Running(KindCommand) != 0 {
		t.Fatal("a challenge began work")
	}
	// A recipient the gate doesn't pair gets none.
	if _, err := c.Challenge(wire.NewUUID()); !errors.Is(err, errNotPaired) {
		t.Fatalf("a stranger: %v", err)
	}
	if m := c.Handle(link.Message{Kind: KindChallenge, Body: wire.NewUUID().Bytes()}); m.Kind != KindUnauthorized {
		t.Fatalf("a stranger over the link: %q", m.Kind)
	}
	if m := c.Handle(link.Message{Kind: KindChallenge, Body: []byte("short")}); m.Kind != KindError {
		t.Fatalf("a malformed body: %q", m.Kind)
	}
}

// A challenge made before a rotation is expired afterwards: the rotation drops it, and the next read
// gets one of the new epoch.
func TestChallengeExpiresWithRotation(t *testing.T) {
	t.Parallel()
	in := gatetest.New(t)
	life := NewLife(DefaultLimits(), nil)
	c := NewChallenges(in.Root, life, nil)
	before := openChallengeHeld(t, c, in)
	// Control: before the rotation, step 1 of admission finds it.
	if _, err := c.Find(in.RecipientID(), before.BootID, before.ChallengeID); err != nil {
		t.Fatalf("before the rotation: %v", err)
	}
	// What vault.Session.Rotate does first, then the new generation and the flip.
	life.BeforeRotate(context.Background())
	in.Rotate()
	in.Flip()
	if _, err := c.Find(in.RecipientID(), before.BootID, before.ChallengeID); !errors.Is(err, ErrChallengeExpired) {
		t.Fatalf("after the rotation: %v", err)
	}
	after := openChallengeHeld(t, c, in)
	if after.Epoch != 2 || string(after.BootID) == string(before.BootID) {
		t.Fatalf("after the rotation: epoch %d", after.Epoch)
	}

	// The epoch alone decides, even if nothing dropped the challenge: the gate moved on.
	held := openChallengeHeld(t, c, in)
	in.Rotate()
	in.Flip()
	if _, err := c.Find(in.RecipientID(), held.BootID, held.ChallengeID); !errors.Is(err, ErrChallengeExpired) {
		t.Fatalf("a held challenge of an ended epoch: %v", err)
	}
	// And a read gives a challenge of the gate's epoch, not the held one.
	if now := openChallengeHeld(t, c, in); now.Epoch != 3 {
		t.Fatalf("epoch %d", now.Epoch)
	}
	// Other ids never match.
	if _, err := c.Find(in.RecipientID(), make([]byte, 32), make([]byte, 32)); !errors.Is(err, ErrChallengeExpired) {
		t.Fatalf("other ids: %v", err)
	}
}

func openChallengeHeld(t *testing.T, c *Challenges, in *gatetest.Installation) *unlock.Challenge {
	t.Helper()
	if _, err := c.Challenge(in.RecipientID()); err != nil {
		t.Fatal(err)
	}
	h, ok := c.life.HeldChallenge(in.RecipientID().String())
	if !ok {
		t.Fatal("not held")
	}
	return h.Value.(*unlock.Challenge) //nolint:forcetypeassert // the service holds these
}

// Over the link: the same bytes while the process lives, new ones from the next process.
func TestChallengeAfterProcessExit(t *testing.T) {
	t.Parallel()
	in := gatetest.New(t)
	release := make(chan struct{})
	sv, _ := newSupervisor(t, func(s *Server, life *Life) {
		s.Handle(KindChallenge, NewChallenges(in.Root, life, nil).Handle)
		handlers(release)(s, life)
	})
	ask := func() []byte {
		t.Helper()
		m := call(t, sv, KindChallenge, string(in.RecipientID().Bytes()))
		if m.Kind != KindChallenge {
			t.Fatalf("answer %q %q", m.Kind, m.Body)
		}
		return m.Body
	}
	first := ask()
	call(t, sv, "admin", "session")
	if second := ask(); string(second) != string(first) || sv.Starts() != 1 {
		t.Fatal("a second read in the same process differs")
	}
	// The session ends; the process exits with the challenge, and the next read reaches a new one.
	close(release)
	waitStopped(t, sv)
	if third := ask(); string(third) == string(first) || sv.Starts() != 2 {
		t.Fatalf("a read after the exit got the old challenge (%d starts)", sv.Starts())
	}
}

// A dropped challenge's key is wiped.
func TestDroppedChallengeWiped(t *testing.T) {
	t.Parallel()
	in := gatetest.New(t)
	life := NewLife(DefaultLimits(), nil)
	c := NewChallenges(in.Root, life, nil)
	ch := openChallengeHeld(t, c, in)
	// Control: while held, its key is there.
	if ch.Wiped() {
		t.Fatal("wiped while held")
	}
	if _, err := c.Find(in.RecipientID(), ch.BootID, ch.ChallengeID); err != nil {
		t.Fatal(err)
	}
	life.DropChallenges()
	if !ch.Wiped() {
		t.Fatal("the dropped challenge's key was not wiped")
	}
}
