package specvec

import (
	"bytes"
	"errors"
	"sort"
)

// Outbox constants.
const (
	KindManifest    = "manifest"
	ProtocolAck     = "lnbridge-ack"
	ProtocolReject  = "lnbridge-reject"
	MaxBatchBytes   = 8 << 20 // Bridge's own limit for a batch's payload
	MaxBatchRows    = 10000
	MaxOverlapRows  = 1000
	MaxContextRows  = 1000 // per batch, counted in its rows
	MaxBatches      = 256  // per delivery
	MinLnxFile      = 150 + 65 + 16 + 64
	MaxLnxFile      = 150 + 65 + (64 << 20) + 64
	MaxAckBody      = 1024
	MaxRejectBody   = 32 << 10
	MaxNamedAccount = 64
	MaxNamedRows    = 256
	MaxReason       = 64
)

// Batch is one waiting `.lnx` file in the manifest.
type Batch struct {
	ExportID string
	Number   uint64
	SHA256   []byte
	Size     uint64
}

// Manifest lists what waits for one phone. It is made from the database alone, so the same state
// gives the same bytes.
type Manifest struct {
	ConnectorID, RecipientID string
	Version                  uint64
	DeliveryID               string // empty when nothing waits
	BatchCount               uint64
	Batches                  []Batch // the waiting ones, in order
}

func (m Manifest) Inner() []byte {
	bs := make([]any, 0, len(m.Batches))
	for _, b := range m.Batches {
		bs = append(bs, Obj{"export_id": b.ExportID, "number": b.Number, "sha256": B64(b.SHA256), "size": b.Size})
	}
	var d any
	if m.DeliveryID != "" {
		d = m.DeliveryID
	}
	return Canon(Obj{"batch_count": m.BatchCount, "batches": bs, "connector_id": m.ConnectorID, "delivery_id": d,
		"kind": KindManifest, "recipient_id": m.RecipientID, "v": 1, "version": m.Version})
}

var ErrManifestMalformed = errors.New("manifest.malformed")

// ParseManifest checks the inner document's shape and its internal rules.
func ParseManifest(in Obj) (Manifest, error) {
	if !Members(in, "batch_count", "batches", "connector_id", "delivery_id", "kind", "recipient_id", "v", "version") {
		return Manifest{}, ErrManifestMalformed
	}
	var m Manifest
	var ok1, ok2, ok3 bool
	m.ConnectorID, ok1 = Str(in, "connector_id")
	m.RecipientID, ok2 = Str(in, "recipient_id")
	m.Version, ok3 = Int(in, "version")
	count, ok4 := Int(in, "batch_count")
	m.BatchCount = count
	list, ok5 := in["batches"].([]any)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ValidUUID(m.ConnectorID) || !ValidUUID(m.RecipientID) ||
		m.Version < 1 || count > MaxBatches {
		return Manifest{}, ErrManifestMalformed
	}
	switch d := in["delivery_id"].(type) {
	case nil:
		if count != 0 || len(list) != 0 {
			return Manifest{}, ErrManifestMalformed
		}
		return m, nil
	case string:
		if !ValidUUID(d) || count == 0 || len(list) == 0 {
			return Manifest{}, ErrManifestMalformed
		}
		m.DeliveryID = d
	default:
		return Manifest{}, ErrManifestMalformed
	}
	seen := map[string]bool{}
	for i, e := range list {
		bo, ok := e.(Obj)
		if !ok || !Members(bo, "export_id", "number", "sha256", "size") {
			return Manifest{}, ErrManifestMalformed
		}
		var b Batch
		b.ExportID, _ = Str(bo, "export_id")
		n, okN := Int(bo, "number")
		sz, okS := Int(bo, "size")
		h, _ := Str(bo, "sha256")
		sum, okH := UnB64(h, 32)
		b.Number, b.Size, b.SHA256 = n, sz, sum
		// Waiting batches run without a gap up to the last one of the delivery.
		want := count - uint64(len(list)) + uint64(i) + 1
		if !okN || !okS || !okH || !ValidUUID(b.ExportID) || seen[b.ExportID] || n != want || sz < MinLnxFile ||
			sz > MaxLnxFile {
			return Manifest{}, ErrManifestMalformed
		}
		seen[b.ExportID] = true
		m.Batches = append(m.Batches, b)
	}
	return m, nil
}

// ---- the phone's view of the manifest

// PhoneOutbox is what the phone remembers between reads, for one pairing.
type PhoneOutbox struct {
	HighestVersion uint64 // 0: no manifest seen since pairing
	HighestInner   []byte // the inner bytes of that version
	DeliveryID     string // the delivery it has imported from, if any
	Committed      uint64 // batches 1..Committed of that delivery are committed
	Rejected       uint64 // the batch of that delivery it rejected (Committed+1), or 0
}

// Verdicts of the phone's manifest check.
const (
	VerdictNothingYet    = "nothing_yet"    // 404 before any manifest: nothing waits yet
	VerdictAccept        = "accept"         // import from the first batch it has not committed
	VerdictRefuseOlder   = "refuse_older"   // a lower version, or 404 after one was seen
	VerdictRefuseChanged = "refuse_changed" // the same version with other bytes
	VerdictRefuseGap     = "refuse_gap"     // the list begins after a batch the phone never committed
	VerdictRefuseForeign = "refuse_foreign" // another installation or pairing
	VerdictRefuseInvalid = "refuse_invalid" // not signed by the pinned bank key, or malformed
)

// ManifestResult is what the phone does next.
type ManifestResult struct {
	Verdict  string
	Reack    []uint64 // listed batches it already committed: acknowledge them again
	Rereject []uint64 // the listed batch it rejected: send the same reject again, then sync
	Import   []uint64 // batches to download and import, in order
}

// CheckManifest is the phone's reader. notFound is a 404 from GET /v1/outbox.
func CheckManifest(bankKey []byte, connectorID, recipientID string, st PhoneOutbox, envelope []byte, notFound bool) ManifestResult {
	if notFound {
		if st.HighestVersion == 0 {
			return ManifestResult{Verdict: VerdictNothingYet}
		}
		return ManifestResult{Verdict: VerdictRefuseOlder}
	}
	in, inner, err := OpenDocument(bankKey, envelope, KindManifest)
	if err != nil {
		return ManifestResult{Verdict: VerdictRefuseInvalid}
	}
	m, err := ParseManifest(in)
	if err != nil {
		return ManifestResult{Verdict: VerdictRefuseInvalid}
	}
	if m.ConnectorID != connectorID || m.RecipientID != recipientID {
		return ManifestResult{Verdict: VerdictRefuseForeign}
	}
	switch {
	case m.Version < st.HighestVersion:
		return ManifestResult{Verdict: VerdictRefuseOlder}
	case m.Version == st.HighestVersion && !bytes.Equal(inner, st.HighestInner):
		return ManifestResult{Verdict: VerdictRefuseChanged}
	}
	r := ManifestResult{Verdict: VerdictAccept}
	if m.DeliveryID == "" {
		return r
	}
	committed, rejected := uint64(0), uint64(0)
	if m.DeliveryID == st.DeliveryID {
		committed, rejected = st.Committed, st.Rejected
	}
	first := m.Batches[0].Number
	if first > committed+1 {
		return ManifestResult{Verdict: VerdictRefuseGap}
	}
	for _, b := range m.Batches {
		switch {
		case b.Number <= committed:
			r.Reack = append(r.Reack, b.Number)
		case rejected != 0 && b.Number >= rejected:
			// The reject waits for the next vault open; nothing after it is imported.
			if b.Number == rejected {
				r.Rereject = append(r.Rereject, b.Number)
			}
			return r
		default:
			r.Import = append(r.Import, b.Number)
		}
	}
	return r
}

// ---- acknowledgement and reject

// AckBody is the body of POST /v1/outbox/{export_id}/ack.
func AckBody(deliveryID, exportID string, number uint64) []byte {
	return Canon(Obj{"delivery_id": deliveryID, "export_id": exportID, "number": number, "protocol": ProtocolAck, "v": 1})
}

// RejectBody is the body of POST /v1/outbox/{export_id}/reject. Named lists are sorted and unique.
func RejectBody(appVersion, deliveryID, exportID string, number uint64, reason string, accounts, rows []string) []byte {
	return Canon(Obj{"app_version": appVersion, "delivery_id": deliveryID, "export_id": exportID,
		"named_accounts": accounts, "named_rows": rows, "number": number, "protocol": ProtocolReject,
		"reason": reason, "v": 1})
}

// Statement is a checked acknowledgement or reject.
type Statement struct {
	Reject               bool
	DeliveryID, ExportID string
	Number               uint64
	AppVersion, Reason   string
	NamedAccounts, Rows  []string
}

// CheckStatement is Bridge's reader of an acknowledgement or reject body (after the token, the
// marker and the signature). pathExportID is the {export_id} of the route.
func CheckStatement(reject bool, pathExportID string, body []byte) (Statement, string) {
	max := MaxAckBody
	names := []string{"delivery_id", "export_id", "number", "protocol", "v"}
	proto := ProtocolAck
	if reject {
		max = MaxRejectBody
		names = []string{"app_version", "delivery_id", "export_id", "named_accounts", "named_rows", "number",
			"protocol", "reason", "v"}
		proto = ProtocolReject
	}
	o, err := ParseCanonical(body, max)
	if err != nil || !Members(o, names...) {
		return Statement{}, "invalid_request"
	}
	s := Statement{Reject: reject}
	p, _ := Str(o, "protocol")
	v, okV := Int(o, "v")
	s.DeliveryID, _ = Str(o, "delivery_id")
	s.ExportID, _ = Str(o, "export_id")
	n, okN := Int(o, "number")
	s.Number = n
	if p != proto || !okV || v != 1 || !okN || n < 1 || n > MaxBatches || !ValidUUID(s.DeliveryID) ||
		!ValidUUID(s.ExportID) || s.ExportID != pathExportID {
		return Statement{}, "invalid_request"
	}
	if !reject {
		return s, ""
	}
	s.AppVersion, _ = Str(o, "app_version")
	s.Reason, _ = Str(o, "reason")
	if !ValidAppVersion(s.AppVersion) || !validReason(s.Reason) {
		return Statement{}, "invalid_request"
	}
	var ok bool
	if s.NamedAccounts, ok = sortedUnique(o["named_accounts"], MaxNamedAccount, ValidUUID); !ok {
		return Statement{}, "invalid_request"
	}
	if s.Rows, ok = sortedUnique(o["named_rows"], MaxNamedRows, validDigest); !ok {
		return Statement{}, "invalid_request"
	}
	return s, ""
}

func validReason(s string) bool {
	if len(s) < 1 || len(s) > MaxReason {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.'
		if !ok {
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
		ok := c >= '0' && c <= '9' || c >= 'a' && c <= 'f'
		if !ok {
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
	for _, e := range list {
		s, ok := e.(string)
		if !ok || !valid(s) {
			return nil, false
		}
		out = append(out, s)
	}
	if !sort.StringsAreSorted(out) {
		return nil, false
	}
	for i := 1; i < len(out); i++ {
		if out[i] == out[i-1] {
			return nil, false
		}
	}
	return out, true
}

// Front's answers to an acknowledgement or reject that passed CheckStatement.
const (
	FrontStored      = "stored"             // 200: kept on disk, applied at the next vault open
	FrontSettled     = "settled"            // 200: nothing waits under that export for this phone
	FrontOutOfOrder  = "out_of_order"       // 409: an earlier batch has no stored acknowledgement
	FrontConflict    = "statement_conflict" // 409: the other kind of statement is stored for this batch
	FrontUnavailable = "unavailable"        // 503: no manifest has been written for this pairing yet
	FrontInvalid     = "invalid_request"
)

// Kinds of stored statement.
const (
	StoredAck    = "ack"
	StoredReject = "reject"
)

// FrontStatement decides an acknowledgement or reject against the current manifest (nil when none has
// been written for this pairing) and the statements front has stored but the vault has not applied yet:
// their kind by batch number, for the listed delivery.
func FrontStatement(m *Manifest, stored map[uint64]string, s Statement) string {
	if m == nil {
		return FrontUnavailable
	}
	var listed *Batch
	for i := range m.Batches {
		if m.Batches[i].ExportID == s.ExportID {
			listed = &m.Batches[i]
		}
	}
	if listed == nil {
		return FrontSettled
	}
	if s.DeliveryID != m.DeliveryID || s.Number != listed.Number {
		return FrontInvalid
	}
	kind := StoredAck
	if s.Reject {
		kind = StoredReject
	}
	if have, ok := stored[s.Number]; ok {
		if have == kind {
			return FrontStored
		}
		return FrontConflict
	}
	// A reject voids its batch and every later one, so each batch before needs a stored acknowledgement.
	for _, b := range m.Batches {
		if b.Number >= s.Number {
			break
		}
		if stored[b.Number] != StoredAck {
			return FrontOutOfOrder
		}
	}
	return FrontStored
}
