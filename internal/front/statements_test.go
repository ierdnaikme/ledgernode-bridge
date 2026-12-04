package front

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"net/http"
	"net/http/httptest"
	"os"
	"syscall"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gatetest"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/outbox"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vectors"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// statementRig is the installation of spec/vectors/outbox-v1.json: its ids and phone key, and, when
// the case has one, manifest C in the outbox.
type statementRig struct {
	in *gatetest.Installation
	h  http.Handler
	m  *outbox.Manifest
}

func newStatementRig(t *testing.T, withManifest bool) *statementRig {
	t.Helper()
	d := vectors.Load(t, "outbox-v1.json")
	conn, _ := wire.ParseUUID(vectors.S(t, d, "inputs", "connector_id"))
	recipient, _ := wire.ParseUUID(vectors.S(t, d, "inputs", "recipient_id"))
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), vectors.Hex(t, d, "inputs", "phone_signing_private_hex"))
	if err != nil {
		t.Fatal(err)
	}
	in := gatetest.NewWith(t, gatetest.Fixed{ConnectorID: conn, RecipientID: recipient, Signing: key})
	r := &statementRig{in: in}
	if err := os.MkdirAll(in.Root.OutboxDir(recipient), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, m := range vectors.L(t, d, "manifests") {
		if m["name"] != "C" {
			continue
		}
		env := []byte(m["envelope"].(string))
		if r.m, err = outbox.InnerOfOwnManifest(env); err != nil {
			t.Fatal(err)
		}
		if withManifest {
			if err := os.WriteFile(in.Root.ManifestPath(recipient), env, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	s := &Statements{Root: in.Root}
	routes := Routes()
	SetHandler(routes, http.MethodPost, "/v1/outbox/{export_id}/ack", s.Handler(false))
	SetHandler(routes, http.MethodPost, "/v1/outbox/{export_id}/reject", s.Handler(true))
	settings := Settings{Profile: Caddy, PhoneHost: "bridge.example.com", AdminHost: "bridge-admin.example.com"}
	r.h = PhoneHandler(settings, routes, nil, NewAuth(in.Root, nil))
	return r
}

// body is the phone's statement of a kind for a batch of manifest C.
func (r *statementRig) body(reject bool, number uint64) (wire.UUID, []byte) {
	for _, b := range r.m.Batches {
		if b.Number == number {
			if reject {
				return b.ExportID, outbox.RejectBody("1.0.0 (100)", r.m.DeliveryID, b.ExportID, number, "decode.unknown", nil, nil)
			}
			return b.ExportID, outbox.AckBody(r.m.DeliveryID, b.ExportID, number)
		}
	}
	panic("no such batch")
}

// store puts a statement in the outbox as front stores one.
func (r *statementRig) store(t *testing.T, reject bool, number uint64) {
	t.Helper()
	id, body := r.body(reject, number)
	op := wire.OpAck
	if reject {
		op = wire.OpReject
	}
	sig, _ := wire.UnB64(r.in.Sign(op, "", body, false), 64)
	if err := os.WriteFile(r.in.Root.StatementPath(r.in.RecipientID(), id, reject), outbox.EncodeStored(sig, body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (r *statementRig) post(reject bool, exportID wire.UUID, body []byte) *httptest.ResponseRecorder {
	kind, op := "ack", wire.OpAck
	if reject {
		kind, op = "reject", wire.OpReject
	}
	return serve(r.h, phoneRequest("POST", "/v1/outbox/"+exportID.String()+"/"+kind, r.in.Token(), body,
		"Content-Type", "application/json", "X-LNB-Signature", r.in.Sign(op, "", body, false)))
}

func (r *statementRig) files(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(r.in.Root.OutboxDir(r.in.RecipientID()))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if _, _, ok := vaultfs.ParseStatementName(e.Name()); ok {
			names = append(names, e.Name())
		}
	}
	return names
}

var answers = map[string]struct {
	status int
	body   string
}{
	"stored":             {200, `{"result":"stored"}`},
	"settled":            {200, `{"result":"settled"}`},
	"invalid_request":    {400, string(api.InvalidRequest.Body())},
	"out_of_order":       {409, string(api.OutOfOrder.Body())},
	"statement_conflict": {409, string(api.StatementConflict.Body())},
	"unavailable":        {503, string(api.Unavailable.Body())},
}

// The thirteen cases of the vectors, end to end over HTTP, each on its own installation.
func TestStatementVectorsOverHTTP(t *testing.T) {
	t.Parallel()
	d := vectors.Load(t, "outbox-v1.json")
	cases := vectors.L(t, d, "front_cases")
	if len(cases) != 13 {
		t.Fatalf("%d cases", len(cases))
	}
	for _, c := range cases {
		name := c["name"].(string)
		_, withManifest := c["manifest"].(string)
		r := newStatementRig(t, withManifest)
		for _, s := range c["stored"].([]any) {
			so := s.(vectors.Doc)
			r.store(t, so["kind"] == "reject", uint64(so["number"].(float64)))
		}
		before := r.files(t)
		body := []byte(c["body"].(string))
		o, _ := wire.Parse(body, outbox.MaxRejectBody)
		es, _ := o.Str("export_id")
		exportID, _ := wire.ParseUUID(es)
		p, _ := o.Str("protocol")
		reject := p == outbox.ProtocolReject
		w := r.post(reject, exportID, body)
		want := answers[c["answer"].(string)]
		if w.Code != want.status || w.Body.String() != want.body {
			t.Errorf("%s: %d %q, want %d %q", name, w.Code, w.Body.String(), want.status, want.body)
			continue
		}
		// A new stored statement is on disk; any other answer stores nothing.
		after := r.files(t)
		n, _ := o.Int("number")
		stored := c["answer"] == "stored"
		for _, x := range c["stored"].([]any) {
			so := x.(vectors.Doc)
			if uint64(so["number"].(float64)) == n && (so["kind"] == "reject") == reject {
				stored = false // the same statement again: already stored
			}
		}
		if stored != (len(after) == len(before)+1) || (!stored && len(after) != len(before)) {
			t.Errorf("%s: %d files before, %d after", name, len(before), len(after))
		}
		if stored {
			b, err := os.ReadFile(r.in.Root.StatementPath(r.in.RecipientID(), exportID, reject))
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			// The vault checks it the same way at its next open.
			pub := r.in.Gate().Pairing.SigningKey
			if _, err := outbox.OpenStored(pub, r.in.ConnectorID(), r.in.RecipientID(), exportID, reject, b); err != nil {
				t.Errorf("%s: the stored file doesn't open: %v", name, err)
			}
		}
	}
}

// A stored file whose signature doesn't verify counts for nothing: it can't stand in for an
// acknowledgement, and it can't hide one.
func TestForgedStoredStatementCountsForNothing(t *testing.T) {
	t.Parallel()
	r := newStatementRig(t, true)
	id2, body2 := r.body(false, 2)
	forged := outbox.EncodeStored(make([]byte, 64), body2)
	if err := os.WriteFile(r.in.Root.StatementPath(r.in.RecipientID(), id2, false), forged, 0o600); err != nil {
		t.Fatal(err)
	}
	id3, body3 := r.body(false, 3)
	expectError(t, r.post(false, id3, body3), api.OutOfOrder)
	// The phone's real acknowledgement of batch 2 is stored over the forged one.
	if w := r.post(false, id2, body2); w.Code != 200 || w.Body.String() != `{"result":"stored"}` {
		t.Fatalf("the real ack: %d %q", w.Code, w.Body.String())
	}
	if b, _ := os.ReadFile(r.in.Root.StatementPath(r.in.RecipientID(), id2, false)); string(b) == string(forged) {
		t.Fatal("the forged file is still there")
	}
	// Control: now batch 3 is taken.
	if w := r.post(false, id3, body3); w.Code != 200 {
		t.Fatalf("batch 3: %d %q", w.Code, w.Body.String())
	}
}

// A stored file too large to be a statement counts for nothing, like a forged one: front answers as
// if batch 2 had no statement, not 500, and never reads the whole file.
func TestOversizedStoredStatementCountsForNothing(t *testing.T) {
	t.Parallel()
	r := newStatementRig(t, true)
	id2, body2 := r.body(false, 2)
	huge := make([]byte, outbox.MaxStoredStatement+1)
	if err := os.WriteFile(r.in.Root.StatementPath(r.in.RecipientID(), id2, false), huge, 0o600); err != nil {
		t.Fatal(err)
	}
	id3, body3 := r.body(false, 3)
	expectError(t, r.post(false, id3, body3), api.OutOfOrder)
	if w := r.post(false, id2, body2); w.Code != 200 || w.Body.String() != `{"result":"stored"}` {
		t.Fatalf("the real ack: %d %q", w.Code, w.Body.String())
	}
	if w := r.post(false, id3, body3); w.Code != 200 {
		t.Fatalf("batch 3: %d %q", w.Code, w.Body.String())
	}
}

// Batch 3 before batch 2 answers 409 and stores nothing; without room, 507 and nothing stored. Not
// parallel: it sets the durable hooks.
func TestStatementOrderAndRoom(t *testing.T) {
	r := newStatementRig(t, true)
	id3, body3 := r.body(false, 3)
	expectError(t, r.post(false, id3, body3), api.OutOfOrder)
	if len(r.files(t)) != 0 {
		t.Fatal("an out-of-order statement was stored")
	}
	id2, body2 := r.body(false, 2)
	restore := durable.SetHooks(durable.Hooks{Point: func(string) error { return syscall.ENOSPC }})
	w := r.post(false, id2, body2)
	restore()
	expectError(t, w, api.InsufficientStorage)
	if len(r.files(t)) != 0 {
		t.Fatal("stored without room")
	}
	// Control: with room, stored.
	if w := r.post(false, id2, body2); w.Code != 200 || len(r.files(t)) != 1 {
		t.Fatalf("with room: %d", w.Code)
	}
	// A body whose export id differs from the path's breaks the route's rules.
	expectError(t, r.post(false, id3, body2), api.InvalidRequest)
}
