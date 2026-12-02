package outbox

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

func TestOpenStored(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	connector, recipient, delivery, export := wire.NewUUID(), wire.NewUUID(), wire.NewUUID(), wire.NewUUID()
	sign := func(op string, body []byte) []byte {
		h := sha256.Sum256(wire.PhoneMessage(op, connector.String(), recipient.String(), "", body))
		r, s, err := ecdsa.Sign(rand.Reader, key, h[:])
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return sig
	}
	ack := AckBody(delivery, export, 2)
	stored := EncodeStored(sign(wire.OpAck, ack), ack)
	st, err := OpenStored(public, connector, recipient, export, false, stored)
	if err != nil || st.Number != 2 || st.DeliveryID != delivery || st.Reject {
		t.Fatalf("a good acknowledgement: %v", err)
	}
	reject := RejectBody("1.0.0 (100)", delivery, export, 2, "decode.account_name_empty", []string{}, []string{})
	if st, err := OpenStored(public, connector, recipient, export, true, EncodeStored(sign(wire.OpReject, reject), reject)); err != nil || !st.Reject {
		t.Fatalf("a good reject: %v", err)
	}

	for name, tc := range map[string]struct {
		reject bool
		export wire.UUID
		other  wire.UUID
		stored []byte
	}{
		"signed as a reject, stored as an ack": {false, export, recipient, EncodeStored(sign(wire.OpReject, ack), ack)},
		"under another batch's name":           {false, wire.NewUUID(), recipient, stored},
		"for another pairing":                  {false, export, wire.NewUUID(), stored},
		"a changed body":                       {false, export, recipient, append(append([]byte{}, stored...), ' ')},
		"a signature only":                     {false, export, recipient, stored[:64]},
		"too long":                             {false, export, recipient, make([]byte, MaxStoredStatement+1)},
	} {
		if _, err := OpenStored(public, connector, tc.other, tc.export, tc.reject, tc.stored); !errors.Is(err, ErrStoredInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
