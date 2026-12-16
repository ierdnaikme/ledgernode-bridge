package outbox

import (
	"errors"

	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// A stored statement is the phone's 64-byte signature followed by the exact body it signed. Front
// stores one per batch in the pairing's outbox directory; the vault checks it again before it
// applies it, so a file counts only if its signature verifies (spec/outbox.md, section 8).
const (
	signatureSize = 64
	// MaxStoredStatement is the largest stored statement: a signature and the largest body.
	MaxStoredStatement = signatureSize + MaxRejectBody
)

// ErrStoredInvalid reports a stored statement that is too short or too long, whose signature does not
// verify, or whose body breaks its rules.
var ErrStoredInvalid = errors.New("outbox: the stored statement is not valid")

// EncodeStored is what front stores for a statement: the signature, then the body.
func EncodeStored(signature, body []byte) []byte {
	return append(append(make([]byte, 0, len(signature)+len(body)), signature...), body...)
}

// OpenStored checks a stored statement for the batch named by its file: the phone's signature with
// its signing key, over the pairing's ids, and then the body.
func OpenStored(signingKey []byte, connectorID, recipientID, exportID wire.UUID, reject bool, stored []byte) (*Statement, error) {
	if len(stored) <= signatureSize || len(stored) > MaxStoredStatement {
		return nil, ErrStoredInvalid
	}
	signature, body := stored[:signatureSize], stored[signatureSize:]
	op := wire.OpAck
	if reject {
		op = wire.OpReject
	}
	message := wire.PhoneMessage(op, connectorID.String(), recipientID.String(), "", body)
	if !wire.VerifyPhone(signingKey, message, signature) {
		return nil, ErrStoredInvalid
	}
	s, err := ParseStatement(reject, exportID, body)
	if err != nil {
		return nil, ErrStoredInvalid
	}
	return s, nil
}
