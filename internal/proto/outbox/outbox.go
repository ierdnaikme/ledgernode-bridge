// Package outbox holds the outbox documents (spec/outbox.md): the signed manifest, the bodies of
// acknowledgements and rejects, and front's decision on a statement.
package outbox

import (
	"crypto/ed25519"
	"slices"

	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Limits and names of spec/outbox.md.
const (
	KindManifest   = "manifest"
	ProtocolAck    = "lnbridge-ack"
	ProtocolReject = "lnbridge-reject"

	MaxBatchPayload  = 8 << 20
	MaxBatchRows     = 10000
	MaxBatches       = 256
	MaxOverlapRows   = 1000
	MaxContextRows   = 1000
	MinLnxFile       = 150 + 65 + 16 + 64
	MaxLnxFile       = 150 + 65 + (64 << 20) + 64
	MaxAckBody       = 1024
	MaxRejectBody    = 32 << 10
	MaxNamedAccounts = 64
	MaxNamedRows     = 256
	MaxReason        = 64
	MaxAppVersion    = 64
)

// ErrManifestMalformed reports a manifest that breaks a rule of spec/outbox.md, section 3.
const ErrManifestMalformed wire.Name = "manifest.malformed"

// Batch is one waiting batch in a manifest.
type Batch struct {
	ExportID wire.UUID
	Number   uint64
	SHA256   []byte
	Size     uint64
}

// Manifest is what waits for one phone.
type Manifest struct {
	ConnectorID, RecipientID wire.UUID
	Version                  uint64
	DeliveryID               wire.UUID // zero when nothing waits
	BatchCount               uint64
	Batches                  []Batch
}

// Inner is the canonical inner document. It holds no time, so the same state gives the same bytes.
func (m Manifest) Inner() []byte {
	list := make([]any, 0, len(m.Batches))
	for _, b := range m.Batches {
		list = append(list, wire.Object{"export_id": b.ExportID.String(), "number": b.Number, "sha256": wire.B64(b.SHA256), "size": b.Size})
	}
	var delivery any
	if !m.DeliveryID.IsZero() {
		delivery = m.DeliveryID.String()
	}
	return wire.MustMarshal(wire.Object{
		"batch_count": m.BatchCount, "batches": list, "connector_id": m.ConnectorID.String(),
		"delivery_id": delivery, "kind": KindManifest, "recipient_id": m.RecipientID.String(), "v": 1,
		"version": m.Version,
	})
}

// Signed is the manifest signed with the bank-data key.
func (m Manifest) Signed(bankKey ed25519.PrivateKey) []byte { return wire.Sign(bankKey, m.Inner()) }

// Listed returns the batch with the export id, or nil.
func (m *Manifest) Listed(exportID wire.UUID) *Batch {
	for i := range m.Batches {
		if m.Batches[i].ExportID == exportID {
			return &m.Batches[i]
		}
	}
	return nil
}

// ParseManifestInner checks a manifest's inner document and its rules.
func ParseManifestInner(inner []byte) (*Manifest, error) {
	o, err := wire.Parse(inner, wire.MaxSignedDocument)
	if err != nil || !o.Exact("batch_count", "batches", "connector_id", "delivery_id", "kind", "recipient_id", "v", "version") {
		return nil, ErrManifestMalformed
	}
	kind, _ := o.Str("kind")
	v, okV := o.Int("v")
	var m Manifest
	conn, _ := o.Str("connector_id")
	recip, _ := o.Str("recipient_id")
	var e1, e2 error
	m.ConnectorID, e1 = wire.ParseUUID(conn)
	m.RecipientID, e2 = wire.ParseUUID(recip)
	version, okVer := o.Int("version")
	count, okC := o.Int("batch_count")
	list, okL := o.Arr("batches")
	m.Version, m.BatchCount = version, count
	if kind != KindManifest || !okV || v != 1 || e1 != nil || e2 != nil || !okVer || version < 1 || !okC || !okL || count > MaxBatches {
		return nil, ErrManifestMalformed
	}
	if o.IsNull("delivery_id") {
		if count != 0 || len(list) != 0 {
			return nil, ErrManifestMalformed
		}
		return &m, nil
	}
	ds, ok := o.Str("delivery_id")
	if !ok {
		return nil, ErrManifestMalformed
	}
	if m.DeliveryID, err = wire.ParseUUID(ds); err != nil || count == 0 || len(list) == 0 || uint64(len(list)) > count {
		return nil, ErrManifestMalformed
	}
	seen := map[wire.UUID]bool{}
	for i, e := range list {
		bo, ok := e.(wire.Object)
		if !ok || !bo.Exact("export_id", "number", "sha256", "size") {
			return nil, ErrManifestMalformed
		}
		var b Batch
		es, _ := bo.Str("export_id")
		hs, _ := bo.Str("sha256")
		var eE, eH error
		b.ExportID, eE = wire.ParseUUID(es)
		b.SHA256, eH = wire.UnB64(hs, 32)
		n, okN := bo.Int("number")
		size, okS := bo.Int("size")
		b.Number, b.Size = n, size
		want := count - uint64(len(list)) + uint64(i) + 1
		if eE != nil || eH != nil || !okN || !okS || n != want || seen[b.ExportID] || size < MinLnxFile || size > MaxLnxFile {
			return nil, ErrManifestMalformed
		}
		seen[b.ExportID] = true
		m.Batches = append(m.Batches, b)
	}
	return &m, nil
}

// OpenManifest checks a signed manifest with the bank-data key, then its rules.
func OpenManifest(bankKey ed25519.PublicKey, envelope []byte) (*Manifest, []byte, error) {
	_, inner, err := wire.OpenSigned(bankKey, envelope, KindManifest)
	if err != nil {
		return nil, nil, err
	}
	m, err := ParseManifestInner(inner)
	return m, inner, err
}

// InnerOfOwnManifest returns the inner document of a manifest this installation wrote, without the
// signature check: front holds no bank-data key and reads only its own outbox.
func InnerOfOwnManifest(envelope []byte) (*Manifest, error) {
	o, err := wire.Parse(envelope, wire.MaxSignedDocument)
	if err != nil || !o.Exact("body", "signature") {
		return nil, ErrManifestMalformed
	}
	body, _ := o.Str("body")
	inner, err := wire.UnB64Any(body)
	if err != nil {
		return nil, ErrManifestMalformed
	}
	return ParseManifestInner(inner)
}

// Statement is a checked acknowledgement or reject.
type Statement struct {
	Reject        bool
	DeliveryID    wire.UUID
	ExportID      wire.UUID
	Number        uint64
	AppVersion    string
	Reason        string
	NamedAccounts []string
	NamedRows     []string
}

// ErrStatementInvalid reports a body that breaks its rules: 400 invalid_request.
const ErrStatementInvalid wire.Name = "statement.invalid"

// AckBody is the acknowledgement body the phone sends.
func AckBody(deliveryID, exportID wire.UUID, number uint64) []byte {
	return wire.MustMarshal(wire.Object{"delivery_id": deliveryID.String(), "export_id": exportID.String(), "number": number, "protocol": ProtocolAck, "v": 1})
}

// RejectBody is the reject body the phone sends. The lists must be sorted and without repeats.
func RejectBody(appVersion string, deliveryID, exportID wire.UUID, number uint64, reason string, accounts, rows []string) []byte {
	return wire.MustMarshal(wire.Object{
		"app_version": appVersion, "delivery_id": deliveryID.String(), "export_id": exportID.String(),
		"named_accounts": accounts, "named_rows": rows, "number": number, "protocol": ProtocolReject,
		"reason": reason, "v": 1,
	})
}

// ParseStatement checks an acknowledgement or reject body against its route's export id.
func ParseStatement(reject bool, pathExportID wire.UUID, body []byte) (*Statement, error) {
	max, proto := MaxAckBody, ProtocolAck
	names := []string{"delivery_id", "export_id", "number", "protocol", "v"}
	if reject {
		max, proto = MaxRejectBody, ProtocolReject
		names = []string{"app_version", "delivery_id", "export_id", "named_accounts", "named_rows", "number", "protocol", "reason", "v"}
	}
	o, err := wire.Parse(body, max)
	if err != nil || !o.Exact(names...) {
		return nil, ErrStatementInvalid
	}
	s := Statement{Reject: reject}
	p, _ := o.Str("protocol")
	v, okV := o.Int("v")
	ds, _ := o.Str("delivery_id")
	es, _ := o.Str("export_id")
	var e1, e2 error
	s.DeliveryID, e1 = wire.ParseUUID(ds)
	s.ExportID, e2 = wire.ParseUUID(es)
	n, okN := o.Int("number")
	s.Number = n
	if p != proto || !okV || v != 1 || e1 != nil || e2 != nil || !okN || n < 1 || n > MaxBatches || s.ExportID != pathExportID {
		return nil, ErrStatementInvalid
	}
	if !reject {
		return &s, nil
	}
	s.AppVersion, _ = o.Str("app_version")
	s.Reason, _ = o.Str("reason")
	var ok1, ok2 bool
	s.NamedAccounts, ok1 = sortedUnique(o["named_accounts"], MaxNamedAccounts, wire.ValidUUID)
	s.NamedRows, ok2 = sortedUnique(o["named_rows"], MaxNamedRows, validDigest)
	if len(s.AppVersion) < 1 || len(s.AppVersion) > MaxAppVersion || !validReason(s.Reason) || !ok1 || !ok2 {
		return nil, ErrStatementInvalid
	}
	return &s, nil
}

func validReason(s string) bool {
	if len(s) < 1 || len(s) > MaxReason {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

func validDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func sortedUnique(v any, max int, valid func(string) bool) ([]string, bool) {
	list, ok := v.([]any)
	if !ok || len(list) > max {
		return nil, false
	}
	out := make([]string, 0, len(list))
	for i, e := range list {
		s, ok := e.(string)
		if !ok || !valid(s) || (i > 0 && s <= out[i-1]) {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// Decision is front's answer to a checked statement (spec/outbox.md, section 8).
type Decision string

// Front's decisions, with their HTTP meaning.
const (
	Stored      Decision = "stored"             // 200 {"result":"stored"}; store it first if new
	Settled     Decision = "settled"            // 200 {"result":"settled"}
	Invalid     Decision = "invalid_request"    // 400
	OutOfOrder  Decision = "out_of_order"       // 409
	Conflict    Decision = "statement_conflict" // 409
	Unavailable Decision = "unavailable"        // 503
)

// StoredKind is the kind of a statement front has stored and the vault has not applied.
type StoredKind string

// Stored kinds.
const (
	StoredAck    StoredKind = "ack"
	StoredReject StoredKind = "reject"
)

// Decide returns the first fitting row of spec/outbox.md, section 8, for a statement, given the
// current manifest (nil before the pairing's first) and the stored statements of the listed delivery
// by batch number. needsWrite is true when the answer is Stored and the statement is new, so front
// must store it durably before it answers.
func Decide(m *Manifest, stored map[uint64]StoredKind, s *Statement) (d Decision, needsWrite bool) {
	if m == nil {
		return Unavailable, false
	}
	listed := m.Listed(s.ExportID)
	if listed == nil {
		return Settled, false
	}
	if s.DeliveryID != m.DeliveryID || s.Number != listed.Number {
		return Invalid, false
	}
	kind := StoredAck
	if s.Reject {
		kind = StoredReject
	}
	if have, ok := stored[s.Number]; ok {
		if have == kind {
			return Stored, false
		}
		return Conflict, false
	}
	numbers := make([]uint64, 0, len(m.Batches))
	for _, b := range m.Batches {
		numbers = append(numbers, b.Number)
	}
	slices.Sort(numbers)
	for _, n := range numbers {
		if n >= s.Number {
			break
		}
		if stored[n] != StoredAck {
			return OutOfOrder, false
		}
	}
	return Stored, true
}
