package unlock

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Values inherited unchanged from ln-unseal version 1, and Bridge's limits around them.
const (
	unsealProtocol  = "ln-unseal"
	domainUnsealAAD = "LN-UNSEAL-AAD-v1"
	infoUnsealReq   = "ln-unseal-request-v1"
	operationFetch  = "fetch_export"

	KindChallenge    = "challenge"
	MaxChallengeDoc  = 1024
	MaxRequestDoc    = 4096
	MaxSyncBody      = 8 << 10
	MaxAppVersion    = 64
	ChallengeLife    = 90 * time.Second
	UnsealAADSize    = 188
	UnsealPlainSize  = 109
	ChallengeRandLen = 32
)

// The member orders ln-unseal version 1 froze.
var (
	challengeKeys = []string{"unseal_protocol", "unseal_version", "connector_id", "recipient_id", "unlock_slot_id",
		"storage_key_epoch", "boot_id", "challenge_id", "challenge", "unseal_public_key", "expires_at"}
	requestKeys = []string{"unseal_protocol", "unseal_version", "connector_id", "recipient_id", "unlock_slot_id",
		"storage_key_epoch", "boot_id", "challenge_id", "challenge", "expires_at", "operation", "encapsulated_key",
		"ciphertext"}
)

// Errors of the sync request.
const (
	ErrRequestMalformed wire.Name = "request.malformed"
	ErrRequestMismatch  wire.Name = "request.mismatch"
	ErrRequestOpen      wire.Name = "request.does_not_open"
)

// Challenge is one unlock challenge with its key (spec/unlock.md, section 6).
type Challenge struct {
	ConnectorID, RecipientID, SlotID wire.UUID
	Epoch                            uint64
	BootID, ChallengeID, Nonce       []byte // 32 bytes each
	PublicKey                        []byte // 65 bytes
	ExpiresAt                        time.Time

	private []byte
	signed  []byte
}

// NewChallenge makes a challenge with a new P-256 key and new random ids, good for 90 seconds.
func NewChallenge(rnd io.Reader, connectorID, recipientID, slotID wire.UUID, epoch uint64, now time.Time) (*Challenge, error) {
	k, err := ecdh.P256().GenerateKey(rnd)
	if err != nil {
		return nil, err
	}
	ids := make([]byte, 3*ChallengeRandLen)
	if _, err := io.ReadFull(rnd, ids); err != nil {
		return nil, err
	}
	return &Challenge{
		ConnectorID: connectorID, RecipientID: recipientID, SlotID: slotID, Epoch: epoch,
		BootID: ids[:32], ChallengeID: ids[32:64], Nonce: ids[64:],
		PublicKey: k.PublicKey().Bytes(), ExpiresAt: now.Add(ChallengeLife).UTC().Truncate(time.Second),
		private: k.Bytes(),
	}, nil
}

// ChallengeWithKey rebuilds a challenge from fixed values, for tests with known answers.
func ChallengeWithKey(private32 []byte, c Challenge) (*Challenge, error) {
	k, err := ecdh.P256().NewPrivateKey(private32)
	if err != nil {
		return nil, err
	}
	c.private = append([]byte(nil), private32...)
	c.PublicKey = k.PublicKey().Bytes()
	return &c, nil
}

// Wipe forgets the challenge key.
func (c *Challenge) Wipe() { wire.Wipe(c.private) }

// Wiped reports whether the challenge key has been forgotten.
func (c *Challenge) Wiped() bool { return wire.IsZero(c.private) }

// Expired reports whether the challenge has ended at now.
func (c *Challenge) Expired(now time.Time) bool { return !now.Before(c.ExpiresAt) }

// Doc is the challenge document in its frozen member order.
func (c *Challenge) Doc() []byte {
	return wire.MustMarshal(wire.Ordered{Keys: challengeKeys, Values: map[string]any{
		"unseal_protocol": unsealProtocol, "unseal_version": 1,
		"connector_id": c.ConnectorID.String(), "recipient_id": c.RecipientID.String(),
		"unlock_slot_id": c.SlotID.String(), "storage_key_epoch": c.Epoch,
		"boot_id": wire.B64(c.BootID), "challenge_id": wire.B64(c.ChallengeID), "challenge": wire.B64(c.Nonce),
		"unseal_public_key": wire.B64(c.PublicKey), "expires_at": wire.FormatTime(c.ExpiresAt),
	}})
}

// Signed is the answer of GET /v1/sync/challenge: a signed document of kind challenge. It is made
// once, so every read of one challenge returns the same bytes.
func (c *Challenge) Signed(bridgeKey ed25519.PrivateKey) []byte {
	if c.signed == nil {
		inner := wire.MustMarshal(wire.Object{"challenge": wire.B64(c.Doc()), "kind": KindChallenge, "v": 1})
		c.signed = wire.Sign(bridgeKey, inner)
	}
	return c.signed
}

// AAD is the 188-byte AAD of the sealed request.
func (c *Challenge) AAD() []byte {
	a := make([]byte, 0, UnsealAADSize)
	a = append(a, domainUnsealAAD...)
	a = append(a, c.ConnectorID[:]...)
	a = append(a, c.RecipientID[:]...)
	a = append(a, c.SlotID[:]...)
	a = binary.BigEndian.AppendUint64(a, c.Epoch)
	a = append(a, c.BootID...)
	a = append(a, c.ChallengeID...)
	a = append(a, c.Nonce...)
	a = binary.BigEndian.AppendUint64(a, uint64(c.ExpiresAt.Unix())) //nolint:gosec // times after 1970
	return append(a, operationFetch...)
}

// Request is a parsed ln-unseal version 1 activation request.
type Request struct {
	ConnectorID, RecipientID, SlotID wire.UUID
	Epoch                            uint64
	BootID, ChallengeID, Nonce       []byte
	ExpiresAt                        string
	Enc, CT                          []byte
}

// ParseRequest reads a request document in its frozen order, at most 4096 bytes.
func ParseRequest(doc []byte) (*Request, error) {
	o, err := wire.ParseOrdered(doc, MaxRequestDoc, requestKeys)
	if err != nil {
		return nil, ErrRequestMalformed
	}
	var r Request
	ok := true
	str := func(k string) string {
		s, good := o.Str(k)
		ok = ok && good
		return s
	}
	uuid := func(k string) wire.UUID {
		u, err := wire.ParseUUID(str(k))
		ok = ok && err == nil
		return u
	}
	bin := func(k string, n int) []byte {
		b, err := wire.UnB64(str(k), n)
		ok = ok && err == nil && !wire.IsZero(b)
		return b
	}
	v, okV := o.U64("unseal_version")
	epoch, okE := o.U64("storage_key_epoch")
	r.ConnectorID, r.RecipientID, r.SlotID = uuid("connector_id"), uuid("recipient_id"), uuid("unlock_slot_id")
	r.Epoch = epoch
	r.BootID, r.ChallengeID, r.Nonce = bin("boot_id", 32), bin("challenge_id", 32), bin("challenge", 32)
	r.ExpiresAt = str("expires_at")
	_, errT := wire.ParseTime(r.ExpiresAt)
	r.Enc = bin("encapsulated_key", wire.EncapsulatedKeySize)
	ct, errC := wire.UnB64Any(str("ciphertext"))
	r.CT = ct
	if !ok || !okV || v != 1 || !okE || errT != nil || errC != nil || str("unseal_protocol") != unsealProtocol ||
		str("operation") != operationFetch || len(ct) != UnsealPlainSize+wire.AEADOverhead {
		return nil, ErrRequestMalformed
	}
	return &r, nil
}

// Matches reports whether every cleartext value of the request equals the challenge's.
func (c *Challenge) Matches(r *Request) bool {
	eq := func(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }
	return r.ConnectorID == c.ConnectorID && r.RecipientID == c.RecipientID && r.SlotID == c.SlotID &&
		r.Epoch == c.Epoch && eq(r.BootID, c.BootID) && eq(r.ChallengeID, c.ChallengeID) && eq(r.Nonce, c.Nonce) &&
		r.ExpiresAt == wire.FormatTime(c.ExpiresAt)
}

// OpenCredential opens the request's ciphertext with the challenge key and returns the device
// unlock credential. The plaintext must be exactly the 109-byte form with an empty list.
func (c *Challenge) OpenCredential(r *Request) ([]byte, error) {
	if !c.Matches(r) {
		return nil, ErrRequestMismatch
	}
	p, err := wire.Open(c.private, infoUnsealReq, c.AAD(), r.Enc, r.CT)
	if err != nil {
		return nil, ErrRequestOpen
	}
	defer wire.Wipe(p)
	return ParseUnsealPlaintext(p)
}

const (
	plainPrefix = `{"v":1,"device_unlock_credential":"`
	plainSuffix = `","acknowledged_export_ids":[]}`
)

// ParseUnsealPlaintext accepts exactly the 109-byte plaintext and returns its credential.
func ParseUnsealPlaintext(p []byte) ([]byte, error) {
	if len(p) != UnsealPlainSize || string(p[:len(plainPrefix)]) != plainPrefix || string(p[len(p)-len(plainSuffix):]) != plainSuffix {
		return nil, ErrRequestOpen
	}
	cred, err := wire.UnB64(string(p[len(plainPrefix):len(p)-len(plainSuffix)]), 32)
	if err != nil || wire.IsZero(cred) {
		return nil, ErrRequestOpen
	}
	return cred, nil
}

// SyncBody is the body of POST /v1/sync.
type SyncBody struct {
	AppVersion string
	RequestDoc []byte
	Request    *Request
}

// ErrBodyInvalid reports a sync body that breaks its rules: 400 invalid_request.
var ErrBodyInvalid = errors.New("unlock: invalid sync body")

// ValidAppVersion is 1 to 64 bytes of plain text.
func ValidAppVersion(s string) bool {
	return len(s) >= 1 && len(s) <= MaxAppVersion && wire.PlainText(s)
}

// ParseSyncBody reads a canonical sync body of at most 8 KiB and the request inside it.
func ParseSyncBody(b []byte) (*SyncBody, error) {
	o, err := wire.Parse(b, MaxSyncBody)
	if err != nil || !o.Exact("app_version", "request") {
		return nil, ErrBodyInvalid
	}
	av, ok1 := o.Str("app_version")
	rq, ok2 := o.Str("request")
	if !ok1 || !ok2 || !ValidAppVersion(av) {
		return nil, ErrBodyInvalid
	}
	doc, err := wire.UnB64Any(rq)
	if err != nil {
		return nil, ErrBodyInvalid
	}
	r, err := ParseRequest(doc)
	if err != nil {
		return nil, ErrBodyInvalid
	}
	return &SyncBody{AppVersion: av, RequestDoc: doc, Request: r}, nil
}
