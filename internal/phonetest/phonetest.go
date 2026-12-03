// Package phonetest is a fake phone for tests: it reads a challenge as the phone does, seals its
// credential to it, and signs its requests. It uses the reference code of spec/ (internal/specvec), so
// that Bridge's own protocol code is checked against an independent implementation. Tests only.
package phonetest

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/specvec"
)

// Phone is what a paired phone keeps.
type Phone struct {
	BridgeKey    ed25519.PublicKey
	ConnectorID  string
	RecipientID  string
	UnlockSlotID string
	Credential   []byte // the device unlock credential
	Token        string
	Signing      *ecdsa.PrivateKey
	HighestEpoch uint64
}

// New makes a phone from its stored values; signingKey is the P-256 private scalar.
func New(bridgeKey ed25519.PublicKey, connectorID, recipientID, slotID string, credential []byte, token string, signingKey []byte) (*Phone, error) {
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), signingKey)
	if err != nil {
		return nil, err
	}
	return &Phone{BridgeKey: bridgeKey, ConnectorID: connectorID, RecipientID: recipientID, UnlockSlotID: slotID,
		Credential: credential, Token: token, Signing: k}, nil
}

// ReadChallenge checks a challenge answer as the phone does before Face ID.
func (p *Phone) ReadChallenge(answer []byte, now time.Time) (specvec.Challenge, error) {
	return specvec.CheckChallenge(specvec.PhoneState{BridgeKey: p.BridgeKey, ConnectorID: p.ConnectorID,
		RecipientID: p.RecipientID, UnlockSlotID: p.UnlockSlotID, HighestEpoch: p.HighestEpoch}, answer, now)
}

// SyncBody is the body of POST /v1/sync for a challenge answer, with the phone's credential.
func (p *Phone) SyncBody(answer []byte, appVersion string, now time.Time) ([]byte, error) {
	return p.SyncBodyWith(answer, appVersion, p.Credential, now)
}

// SyncBodyWith seals another credential, as a phone with a wrong one would.
func (p *Phone) SyncBodyWith(answer []byte, appVersion string, credential []byte, now time.Time) ([]byte, error) {
	c, err := p.ReadChallenge(answer, now)
	if err != nil {
		return nil, err
	}
	enc, ct := specvec.Seal(rand.Reader, c.PublicKey, specvec.InfoUnsealReq, c.UnsealAAD(), specvec.UnsealPlaintext(credential))
	return specvec.SyncBody(appVersion, c.RequestDoc(enc, ct)), nil
}

// Sign signs a request that changes something (spec/conventions.md, section 6).
func (p *Phone) Sign(op, idempotencyKey string, body []byte) string {
	msg := specvec.PhoneMessage(op, p.ConnectorID, p.RecipientID, idempotencyKey, body)
	h := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, p.Signing, h[:])
	if err != nil {
		panic(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return specvec.B64(sig)
}
