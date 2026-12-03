package link

import (
	"errors"
	"strings"
	"testing"
)

func TestCallbackRoundTrip(t *testing.T) {
	for _, c := range []Callback{
		{Provider: CallbackEnableBanking, State: "s-1", Code: "code-1"},
		{Provider: CallbackGoCardless, State: strings.Repeat("x", MaxCallbackState)},
		{Provider: CallbackEnableBanking, State: "s", Code: strings.Repeat("c", MaxCallbackCode)},
	} {
		b, err := c.Encode()
		if err != nil {
			t.Fatalf("%+v: %v", c.Provider, err)
		}
		got, err := DecodeCallback(b)
		if err != nil || got != c {
			t.Fatalf("round trip: %v", err)
		}
		// Every cut short and every byte added is refused.
		for i := range b {
			if _, err := DecodeCallback(b[:i]); !errors.Is(err, ErrProtocol) {
				t.Fatalf("cut at %d decoded", i)
			}
		}
		if _, err := DecodeCallback(append(b, 0)); !errors.Is(err, ErrProtocol) {
			t.Fatal("a trailing byte decoded")
		}
	}
}

func TestCallbackRefusesWhatBridgeNeverSends(t *testing.T) {
	for _, c := range []Callback{
		{Provider: "other", State: "s"},
		{Provider: CallbackEnableBanking},
		{Provider: CallbackEnableBanking, State: strings.Repeat("x", MaxCallbackState+1)},
		{Provider: CallbackEnableBanking, State: "s", Code: strings.Repeat("c", MaxCallbackCode+1)},
	} {
		if _, err := c.Encode(); err == nil {
			t.Fatalf("encoded %q/%d/%d", c.Provider, len(c.State), len(c.Code))
		}
	}
	if _, err := DecodeCallback([]byte{9, 0, 1, 's', 0, 0}); !errors.Is(err, ErrProtocol) {
		t.Fatal("an unknown provider byte decoded")
	}
}
