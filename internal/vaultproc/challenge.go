package vaultproc

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Messages of the challenge route (spec/unlock.md, section 6).
const (
	// KindChallenge asks for a phone's challenge; the body is the recipient id front authenticated
	// (16 bytes). The answer carries the signed challenge document.
	KindChallenge = "challenge"
	// KindUnauthorized answers a request for a pairing the gate doesn't list (any more).
	KindUnauthorized = "unauthorized"
)

// ErrChallengeExpired is spec/unlock.md, section 8, step 1: the challenge is gone, replaced, ended,
// or of an epoch that is no longer the gate's. Front answers 410 challenge_expired.
var ErrChallengeExpired = errors.New("vaultproc: the challenge has expired")

// Challenges makes and holds the phones' unlock challenges in the vault process. It reads the gate
// itself, so a challenge's epoch is the gate's, never what front says.
type Challenges struct {
	root vaultfs.Root
	life *Life
	log  *log.Logger

	mu  sync.Mutex
	key ed25519.PrivateKey // the bridge key, read once
}

// NewChallenges returns the challenge service of a vault process.
func NewChallenges(root vaultfs.Root, life *Life, logger *log.Logger) *Challenges {
	return &Challenges{root: root, life: life, log: logger}
}

func (c *Challenges) bridgeKey() (ed25519.PrivateKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.key == nil {
		k, err := vault.LoadBridgeKey(c.root)
		if err != nil {
			return nil, err
		}
		c.key = k
	}
	return c.key, nil
}

// Handle answers KindChallenge.
func (c *Challenges) Handle(m link.Message) link.Message {
	closeFile(m)
	var recipient wire.UUID
	if len(m.Body) != len(recipient) {
		return link.Message{Kind: KindError, Body: []byte("malformed recipient")}
	}
	copy(recipient[:], m.Body)
	body, err := c.Challenge(recipient)
	switch {
	case errors.Is(err, ErrRetired):
		return Refuse(err)
	case errors.Is(err, errNotPaired):
		return link.Message{Kind: KindUnauthorized}
	case err != nil:
		if c.log != nil {
			c.log.Printf("challenge: %v", err)
		}
		return link.Message{Kind: KindError, Body: []byte("no challenge")}
	}
	return link.Message{Kind: KindChallenge, Body: body}
}

var errNotPaired = errors.New("vaultproc: no such pairing")

// Challenge returns the signed challenge for the phone: the one it holds, the same bytes for its 90
// seconds, unless the gate's epoch has moved since it was made; otherwise a new one with a new key.
func (c *Challenges) Challenge(recipient wire.UUID) ([]byte, error) {
	g, _, err := gate.Current(c.root)
	if err != nil {
		return nil, err
	}
	slot, err := deviceSlot(g, recipient)
	if err != nil {
		return nil, err
	}
	phone := recipient.String()
	if h, ok := c.life.HeldChallenge(phone); ok {
		if ch, _ := h.Value.(*unlock.Challenge); ch == nil || ch.Epoch != g.Epoch || ch.SlotID != slot {
			c.life.EndChallenge(phone)
		}
	}
	key, err := c.bridgeKey()
	if err != nil {
		return nil, err
	}
	h, err := c.life.Challenge(phone, func(now, latest time.Time) (Held, error) {
		ch, err := unlock.NewChallenge(rand.Reader, g.ConnectorID, recipient, slot, g.Epoch, now)
		if err != nil {
			return Held{}, err
		}
		if ch.ExpiresAt.After(latest) {
			ch.Wipe()
			return Held{}, fmt.Errorf("vaultproc: a challenge would outlive its %v", latest.Sub(now))
		}
		return Held{Body: ch.Signed(key), Value: ch, Expires: ch.ExpiresAt}, nil
	})
	if err != nil {
		return nil, err
	}
	return h.Body, nil
}

// deviceSlot returns the device slot of the gate's pairing, if the gate pairs this recipient.
func deviceSlot(g *gate.Gate, recipient wire.UUID) (wire.UUID, error) {
	if g.Pairing == nil || g.Pairing.RecipientID != recipient {
		return wire.UUID{}, errNotPaired
	}
	s := g.SlotOf(unlock.KindDevice)
	if s == nil || s.RecipientID != recipient {
		return wire.UUID{}, errNotPaired
	}
	return s.ID, nil
}

// Find returns the phone's current challenge if bootID and challengeID name it and its epoch is
// still the gate's: spec/unlock.md, section 8, step 1. Anything else is ErrChallengeExpired.
func (c *Challenges) Find(recipient wire.UUID, bootID, challengeID []byte) (*unlock.Challenge, error) {
	h, ok := c.life.HeldChallenge(recipient.String())
	if !ok {
		return nil, ErrChallengeExpired
	}
	ch, _ := h.Value.(*unlock.Challenge)
	if ch == nil || subtle.ConstantTimeCompare(ch.BootID, bootID) != 1 || subtle.ConstantTimeCompare(ch.ChallengeID, challengeID) != 1 {
		return nil, ErrChallengeExpired
	}
	g, _, err := gate.Current(c.root)
	if err != nil {
		return nil, err
	}
	if g.Epoch != ch.Epoch {
		c.life.EndChallenge(recipient.String())
		return nil, ErrChallengeExpired
	}
	return ch, nil
}
