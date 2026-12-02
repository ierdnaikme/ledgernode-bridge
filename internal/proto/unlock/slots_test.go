package unlock

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/vectors"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

func uuid(t *testing.T, s string) wire.UUID {
	t.Helper()
	u, err := wire.ParseUUID(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestInheritedDeviceSlot(t *testing.T) {
	d := vectors.Load(t, "unlock-v1.json")
	in := vectors.Get(t, d, "inherited_device_slot")
	s, err := DeriveSlot(vectors.Hex(t, in, "credential_hex"), uuid(t, vectors.S(t, in, "connector_id")), KindDevice, uuid(t, vectors.S(t, in, "slot_id")))
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(s.Public) != vectors.S(t, in, "public_key_hex") {
		t.Fatal("ln-connector's device slot known answer differs")
	}
}

func TestSlotsOfEveryKind(t *testing.T) {
	d := vectors.Load(t, "unlock-v1.json")
	for _, list := range []string{"slots", "passphrase_slots"} {
		for _, v := range vectors.L(t, d, list) {
			s, err := DeriveSlot(vectors.Hex(t, v, "credential_hex"), uuid(t, vectors.S(t, v, "connector_id")), Kind(vectors.S(t, v, "kind")), uuid(t, vectors.S(t, v, "slot_id")))
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(s.Public) != vectors.S(t, v, "public_key_hex") || hex.EncodeToString(s.private) != vectors.S(t, v, "private_key_hex") {
				t.Errorf("%s: key pair differs", v["name"])
			}
		}
	}
	// The kind separates slots of one credential and one slot id.
	cred := vectors.Hex(t, d, "slots", 0, "credential_hex")
	conn := uuid(t, vectors.S(t, d, "slots", 0, "connector_id"))
	seen := map[string]bool{}
	for _, v := range vectors.L(t, d, "kind_separation") {
		s, err := DeriveSlot(cred, conn, Kind(vectors.S(t, v, "kind")), uuid(t, vectors.S(t, v, "slot_id")))
		if err != nil {
			t.Fatal(err)
		}
		pub := hex.EncodeToString(s.Public)
		if pub != vectors.S(t, v, "public_key_hex") {
			t.Errorf("%s: separation key differs", v["kind"])
		}
		if seen[pub] {
			t.Error("two kinds give one key")
		}
		seen[pub] = true
	}
}

func TestDeriveSlotRefusals(t *testing.T) {
	good := bytes.Repeat([]byte{7}, 32)
	conn, slot := wire.NewUUID(), wire.NewUUID()
	if _, err := DeriveSlot(good, conn, KindDevice, slot); err != nil {
		t.Fatalf("control: %v", err)
	}
	cases := []struct {
		name string
		cred []byte
		conn wire.UUID
		kind Kind
		slot wire.UUID
	}{
		{"zero credential", make([]byte, 32), conn, KindDevice, slot},
		{"short credential", good[:31], conn, KindDevice, slot},
		{"zero connector", good, wire.UUID{}, KindDevice, slot},
		{"zero slot", good, conn, KindDevice, wire.UUID{}},
		{"unknown kind", good, conn, Kind("admin"), slot},
	}
	for _, c := range cases {
		if _, err := DeriveSlot(c.cred, c.conn, c.kind, c.slot); !errors.Is(err, ErrSlotInput) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

type fixedReader struct{ b []byte }

func (r *fixedReader) Read(p []byte) (int, error) {
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

func TestRootWrappers(t *testing.T) {
	d := vectors.Load(t, "unlock-v1.json")
	root := vectors.Hex(t, d, "root_key_hex")
	conn := uuid(t, vectors.S(t, d, "slots", 0, "connector_id"))
	slotsByKind := map[string]vectors.Doc{}
	for _, list := range []string{"slots", "passphrase_slots"} {
		for _, v := range vectors.L(t, d, list) {
			if _, ok := slotsByKind[v["kind"].(string)]; !ok {
				slotsByKind[v["kind"].(string)] = v
			}
		}
	}
	wantLen := map[string]int{"device": 116, "passphrase": 104, "recovery": 102}
	for _, w := range vectors.L(t, d, "root_wrappers") {
		kind := Kind(vectors.S(t, w, "kind"))
		var recipient wire.UUID
		if r, ok := w["recipient_id"].(string); ok && r != "" {
			recipient = uuid(t, r)
		}
		slotID := uuid(t, vectors.S(t, w, "slot_id"))
		epoch := vectors.N(t, w, "storage_key_epoch")
		aad := WrapperAAD(conn, recipient, kind, slotID, epoch)
		if hex.EncodeToString(aad) != vectors.S(t, w, "aad_hex") || len(aad) != wantLen[string(kind)] {
			t.Errorf("%s: AAD differs (%d bytes)", kind, len(aad))
		}
		if hex.EncodeToString(WrapperAAD(conn, recipient, kind, slotID, epoch+1)) != vectors.S(t, w, "aad_with_next_epoch_hex") {
			t.Errorf("%s: next epoch AAD differs", kind)
		}
		sv := slotsByKind[string(kind)]
		s, err := DeriveSlot(vectors.Hex(t, sv, "credential_hex"), conn, kind, uuid(t, vectors.S(t, sv, "slot_id")))
		if err != nil {
			t.Fatal(err)
		}
		wr, err := Wrap(&fixedReader{vectors.Hex(t, w, "hpke_randomness_hex")}, root, s.Public, aad)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(wr.Enc) != vectors.S(t, w, "encapsulated_key_hex") || hex.EncodeToString(wr.CT) != vectors.S(t, w, "ciphertext_hex") {
			t.Errorf("%s: wrapper differs", kind)
		}
		got, err := s.OpenRoot(wr, aad)
		if err != nil || !bytes.Equal(got, root) {
			t.Fatalf("%s: wrapper does not open: %v", kind, err)
		}
		if _, err := s.OpenRoot(wr, WrapperAAD(conn, recipient, kind, slotID, epoch+1)); err == nil {
			t.Errorf("%s: wrapper opened under the next epoch's AAD", kind)
		}
		if _, err := s.OpenRoot(Wrapper{Enc: wr.Enc, CT: append(wr.CT, 0)}, aad); !errors.Is(err, ErrWrapperInvalid) {
			t.Errorf("%s: a 49-byte ciphertext was not refused by length", kind)
		}
		if _, err := s.OpenRoot(Wrapper{Enc: wr.Enc[:64], CT: wr.CT}, aad); !errors.Is(err, ErrWrapperInvalid) {
			t.Errorf("%s: a 64-byte encapsulated key was not refused by length", kind)
		}
	}
}

func TestStorageKeys(t *testing.T) {
	d := vectors.Load(t, "unlock-v1.json")
	root := vectors.Hex(t, d, "root_key_hex")
	conn := uuid(t, vectors.S(t, d, "slots", 0, "connector_id"))
	for _, v := range vectors.L(t, d, "storage_keys") {
		k := StorageKey(root, conn, vectors.N(t, v, "storage_key_epoch"))
		if hex.EncodeToString(k[:]) != vectors.S(t, v, "key_hex") {
			t.Errorf("epoch %v: storage key differs", v["storage_key_epoch"])
		}
	}
}
