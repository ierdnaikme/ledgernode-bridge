package outbox

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/vectors"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

func load(t *testing.T) (vectors.Doc, ed25519.PrivateKey) {
	t.Helper()
	d := vectors.Load(t, "outbox-v1.json")
	return d, ed25519.NewKeyFromSeed(vectors.Hex(t, d, "inputs", "bank_seed_hex"))
}

func TestLimits(t *testing.T) {
	d, _ := load(t)
	l := vectors.Get(t, d, "limits")
	for name, want := range map[string]uint64{
		"ack_body": MaxAckBody, "batch_payload_bytes": MaxBatchPayload, "batch_rows": MaxBatchRows,
		"batches_per_delivery": MaxBatches, "context_rows": MaxContextRows, "lnx_file_max": MaxLnxFile,
		"lnx_file_min": MinLnxFile, "named_accounts": MaxNamedAccounts, "named_rows": MaxNamedRows,
		"overlap_rows": MaxOverlapRows, "reason": MaxReason, "reject_body": MaxRejectBody,
	} {
		if vectors.N(t, l, name) != want {
			t.Errorf("%s differs", name)
		}
	}
}

func TestSignedManifests(t *testing.T) {
	d, key := load(t)
	pub := key.Public().(ed25519.PublicKey)
	n := 0
	for _, m := range vectors.L(t, d, "manifests") {
		if m["name"] == "H" {
			if _, _, err := OpenManifest(pub, []byte(m["envelope"].(string))); !errors.Is(err, wire.ErrSignedBadSignature) {
				t.Errorf("H: %v", err)
			}
			continue
		}
		n++
		got, inner, err := OpenManifest(pub, []byte(m["envelope"].(string)))
		if err != nil {
			t.Fatalf("%s: %v", m["name"], err)
		}
		if string(inner) != m["inner"].(string) || string(got.Inner()) != m["inner"].(string) {
			t.Errorf("%s: written back differently", m["name"])
		}
		if string(got.Signed(key)) != m["envelope"].(string) {
			t.Errorf("%s: signed differently", m["name"])
		}
		own, err := InnerOfOwnManifest([]byte(m["envelope"].(string)))
		if err != nil || string(own.Inner()) != string(inner) {
			t.Errorf("%s: front's reader differs", m["name"])
		}
	}
	if n != 9 {
		t.Fatalf("%d manifests", n)
	}
	rej := vectors.L(t, d, "manifest_rejections")
	if len(rej) != 7 {
		t.Fatalf("%d manifest rejections", len(rej))
	}
	for _, r := range rej {
		if _, _, err := OpenManifest(pub, []byte(r["envelope"].(string))); !errors.Is(err, ErrManifestMalformed) {
			t.Errorf("%s: %v", r["name"], err)
		}
	}
}

func TestStatementsAndTheirMessages(t *testing.T) {
	d, _ := load(t)
	in := vectors.Get(t, d, "inputs")
	pub := vectors.B64(t, in, "phone_signing_public_key")
	for _, name := range []string{"acknowledgement", "reject_named", "reject_unnamed"} {
		v := vectors.Get(t, d, name)
		body := []byte(vectors.S(t, v, "body"))
		reject := name != "acknowledgement"
		o, _ := wire.Parse(body, MaxRejectBody)
		es, _ := o.Str("export_id")
		exp, _ := wire.ParseUUID(es)
		s, err := ParseStatement(reject, exp, body)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var again []byte
		if reject {
			again = RejectBody(s.AppVersion, s.DeliveryID, s.ExportID, s.Number, s.Reason, s.NamedAccounts, s.NamedRows)
		} else {
			again = AckBody(s.DeliveryID, s.ExportID, s.Number)
		}
		if !bytes.Equal(again, body) {
			t.Errorf("%s: body written differently", name)
		}
		op := wire.OpAck
		if reject {
			op = wire.OpReject
		}
		msg := wire.PhoneMessage(op, vectors.S(t, in, "connector_id"), vectors.S(t, in, "recipient_id"), "", body)
		if hex.EncodeToString(msg) != vectors.S(t, v, "message_hex") {
			t.Errorf("%s: signed message differs", name)
		}
		if !wire.VerifyPhone(pub, msg, vectors.B64(t, v, "signature")) {
			t.Errorf("%s: signature does not verify", name)
		}
	}
	rej := vectors.L(t, d, "statement_rejections")
	if len(rej) != 10 {
		t.Fatalf("%d statement rejections", len(rej))
	}
	for _, r := range rej {
		path, err := wire.ParseUUID(r["path_export_id"].(string))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseStatement(r["route"] == "reject", path, []byte(r["body"].(string))); !errors.Is(err, ErrStatementInvalid) {
			t.Errorf("%s accepted", r["name"])
		}
	}
}

func TestFrontDecisions(t *testing.T) {
	d, key := load(t)
	pub := key.Public().(ed25519.PublicKey)
	manifests := map[string]*Manifest{}
	for _, m := range vectors.L(t, d, "manifests") {
		if m["name"] == "H" {
			continue
		}
		got, _, err := OpenManifest(pub, []byte(m["envelope"].(string)))
		if err != nil {
			t.Fatal(err)
		}
		manifests[m["name"].(string)] = got
	}
	cases := vectors.L(t, d, "front_cases")
	if len(cases) != 13 {
		t.Fatalf("%d cases", len(cases))
	}
	for _, c := range cases {
		var m *Manifest
		if name, ok := c["manifest"].(string); ok {
			m = manifests[name]
			if m == nil {
				t.Fatalf("%s: no manifest %s", c["name"], name)
			}
		}
		stored := map[uint64]StoredKind{}
		for _, s := range c["stored"].([]any) {
			so := s.(vectors.Doc)
			stored[uint64(so["number"].(float64))] = StoredKind(so["kind"].(string))
		}
		body := []byte(c["body"].(string))
		o, _ := wire.Parse(body, MaxRejectBody)
		es, _ := o.Str("export_id")
		exp, _ := wire.ParseUUID(es)
		p, _ := o.Str("protocol")
		s, err := ParseStatement(p == ProtocolReject, exp, body)
		if err != nil {
			t.Fatalf("%s: %v", c["name"], err)
		}
		got, _ := Decide(m, stored, s)
		if string(got) != c["answer"].(string) {
			t.Errorf("%s: %s, want %s", c["name"], got, c["answer"])
		}
	}
}
