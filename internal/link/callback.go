package link

import (
	"encoding/binary"
	"fmt"
)

// KindBankCallback carries a bank callback that front received on 8787 to the vault process, which
// holds the provider's keys and finishes the authorization (spec/api.md, section 7). Front sends it
// without starting a vault process: a state is good only while the admin session that made it is
// open, and that session lives in a running process. The answer is an empty message of the same
// kind whether or not the state was known; front answers the browser the same either way.
const KindBankCallback = "bank-callback"

// The providers a callback can come from.
const (
	CallbackEnableBanking = "enable_banking"
	CallbackGoCardless    = "gocardless"
)

// Limits on a callback's values. Larger values are no callback Bridge started.
const (
	MaxCallbackState = 256
	MaxCallbackCode  = 2048
)

// Callback is one bank callback: the provider, the state the authorization was started with, and the
// code the bank sent back (empty when it sent none). Front keeps it only in memory and never logs it.
type Callback struct {
	Provider string
	State    string
	Code     string
}

// Encode writes the callback as a message body: the provider's byte, then the state and the code,
// each after its 2-byte big-endian length.
func (c Callback) Encode() ([]byte, error) {
	var p byte
	switch c.Provider {
	case CallbackEnableBanking:
		p = 1
	case CallbackGoCardless:
		p = 2
	default:
		return nil, fmt.Errorf("link: unknown callback provider %q", c.Provider)
	}
	if c.State == "" || len(c.State) > MaxCallbackState || len(c.Code) > MaxCallbackCode {
		return nil, fmt.Errorf("link: callback values out of bounds")
	}
	b := make([]byte, 0, 5+len(c.State)+len(c.Code))
	b = append(b, p)
	b = binary.BigEndian.AppendUint16(b, uint16(len(c.State))) //nolint:gosec // bounded above
	b = append(b, c.State...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(c.Code))) //nolint:gosec // bounded above
	return append(b, c.Code...), nil
}

// DecodeCallback reads a body Encode wrote, refusing anything else.
func DecodeCallback(b []byte) (Callback, error) {
	var c Callback
	if len(b) < 5 {
		return c, ErrProtocol
	}
	switch b[0] {
	case 1:
		c.Provider = CallbackEnableBanking
	case 2:
		c.Provider = CallbackGoCardless
	default:
		return c, ErrProtocol
	}
	b = b[1:]
	n := int(binary.BigEndian.Uint16(b))
	if n == 0 || n > MaxCallbackState || len(b) < 2+n+2 {
		return Callback{}, ErrProtocol
	}
	c.State, b = string(b[2:2+n]), b[2+n:]
	n = int(binary.BigEndian.Uint16(b))
	if n > MaxCallbackCode || len(b) != 2+n {
		return Callback{}, ErrProtocol
	}
	c.Code = string(b[2:])
	return c, nil
}
