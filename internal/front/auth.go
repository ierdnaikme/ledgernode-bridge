package front

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"

	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// AuthKind is what a route asks of the phone (spec/api.md, section 1).
type AuthKind int

// The three kinds.
const (
	AuthNone   AuthKind = iota // /healthz, /v1/pair/complete, the bank callbacks
	AuthToken                  // the token and no revoke marker
	AuthSigned                 // and the signature over the exact body
)

// tokenText is a token's form: 43 characters of base64url, 32 bytes.
const tokenText = 43

// Phone is the pairing a request's token names.
type Phone struct {
	ConnectorID wire.UUID
	RecipientID wire.UUID
	Epoch       uint64 // the gate's storage-key epoch
	signingKey  []byte
}

// Auth checks phones against the gate and the revoke markers. It reads the gate again whenever the
// pointer or the gate's file changed.
type Auth struct {
	root vaultfs.Root
	log  *log.Logger

	mu     sync.Mutex
	cached *gate.Gate
	key    gateKey

	between func() // tests: runs after the pointer is read, to let a flip fall there
}

// gateKey identifies one gate file as read: its generation and its file's identity and change time.
type gateKey struct {
	gen          vaultfs.Generation
	dev, ino     uint64
	size, mtimeN int64
}

// NewAuth returns phone authentication over a data and identity root.
func NewAuth(root vaultfs.Root, logger *log.Logger) *Auth { return &Auth{root: root, log: logger} }

// errNoPairing: no vault, or a vault without a phone.
var errNoPairing = errors.New("front: no pairing")

// Gate returns the current gate, read again when it changed.
func (a *Auth) Gate() (*gate.Gate, error) {
	p, err := a.root.ReadPointer()
	if err != nil {
		return nil, err
	}
	if a.between != nil {
		a.between()
	}
	if k, ok := statGate(a.root, p.Current); ok {
		a.mu.Lock()
		g := a.cached
		same := g != nil && k == a.key
		a.mu.Unlock()
		if same {
			return g, nil
		}
		// Read the pointer and the gate again: a flip may fall between these reads, which
		// gate.Current handles. The key is taken before the read, so a gate that changes during it
		// differs at the next request and is read again.
		g, p2, err := currentGate(a.root)
		if err != nil {
			return nil, err
		}
		if p2.Current == p.Current {
			a.mu.Lock()
			a.cached, a.key = g, k
			a.mu.Unlock()
		}
		return g, nil
	}
	g, _, err := currentGate(a.root)
	return g, err
}

// currentGate is gate.Current, tried again when two flips fell into one read: a phone that stays paired
// is never refused because a rotation was quick.
func currentGate(root vaultfs.Root) (*gate.Gate, vaultfs.Pointer, error) {
	for try := 0; ; try++ {
		g, p, err := gate.Current(root)
		if err == nil || try == 2 || !errors.Is(err, os.ErrNotExist) {
			return g, p, err
		}
	}
}

func statGate(root vaultfs.Root, gen vaultfs.Generation) (gateKey, bool) {
	fi, err := os.Stat(root.GatePath(gen))
	if err != nil {
		return gateKey{}, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return gateKey{}, false
	}
	return gateKey{gen: gen, dev: uint64(st.Dev), ino: st.Ino, size: fi.Size(), mtimeN: fi.ModTime().UnixNano()}, true //nolint:gosec,unconvert // the device number's type differs by system
}

// tokenDigest returns the SHA-256 of the request's token, or false when it has no single token of
// the right form.
func tokenDigest(r *http.Request) ([]byte, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return nil, false
	}
	t, ok := strings.CutPrefix(values[0], "Bearer ")
	if !ok || len(t) != tokenText {
		return nil, false
	}
	raw, err := wire.UnB64(t, 32)
	if err != nil {
		return nil, false
	}
	return wire.SHA256(raw), true
}

// pairingOf returns the gate's pairing when the request's token is the one the gate lists.
func (a *Auth) pairingOf(r *http.Request) (*gate.Gate, []byte, error) {
	digest, ok := tokenDigest(r)
	if !ok {
		return nil, nil, errNoPairing
	}
	g, err := a.Gate()
	if err != nil {
		return nil, nil, err
	}
	if g.Pairing == nil || subtle.ConstantTimeCompare(digest, g.Pairing.TokenSHA256) != 1 {
		return nil, nil, errNoPairing
	}
	return g, digest, nil
}

// TokenKey is the limits' view: a token the gate lists counts against itself.
func (a *Auth) TokenKey(r *http.Request) (string, bool) {
	_, digest, err := a.pairingOf(r)
	if err != nil {
		return "", false
	}
	return hex.EncodeToString(digest), true
}

// Phone runs the first two checks: the token whose SHA-256 the gate lists, then no revoke marker for
// that pairing. Any failure is false: the route answers 401.
func (a *Auth) Phone(r *http.Request) (*Phone, bool) {
	g, _, err := a.pairingOf(r)
	if err != nil {
		if !errors.Is(err, errNoPairing) && !errors.Is(err, vaultfs.ErrNoVault) && a.log != nil {
			a.log.Printf("phone authentication: %v", err)
		}
		return nil, false
	}
	if markers.Refused(a.root, g.ConnectorID, g.Pairing.RecipientID) {
		return nil, false
	}
	return &Phone{ConnectorID: g.ConnectorID, RecipientID: g.Pairing.RecipientID, Epoch: g.Epoch, signingKey: g.Pairing.SigningKey}, true
}

// Verify is the third check: exactly one X-LNB-Signature, 64 bytes in base64url, that verifies with
// the pairing's signing key over the message of spec/conventions.md, section 6.
func (p *Phone) Verify(r *http.Request, op string, body []byte) bool {
	values := r.Header.Values("X-LNB-Signature")
	if len(values) != 1 {
		return false
	}
	sig, err := wire.UnB64(values[0], 64)
	if err != nil {
		return false
	}
	idem := ""
	if op == wire.OpSync {
		idem = r.Header.Get("Idempotency-Key")
	}
	msg := wire.PhoneMessage(op, p.ConnectorID.String(), p.RecipientID.String(), idem, body)
	return wire.VerifyPhone(p.signingKey, msg, sig)
}

type phoneKey struct{}
type bodyKey struct{}

// PhoneOf returns the pairing a request authenticated as, on a route that asks for one.
func PhoneOf(r *http.Request) *Phone {
	p, _ := r.Context().Value(phoneKey{}).(*Phone)
	return p
}

// Body returns a route's body: read within its cap, its signature checked on a signed route, and
// sent as application/json.
func Body(r *http.Request) []byte {
	b, _ := r.Context().Value(bodyKey{}).([]byte)
	return b
}

func withValue(r *http.Request, k, v any) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), k, v))
}
