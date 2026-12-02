package specvec

import (
	"encoding/binary"
	"errors"
	"time"
)

// Sync constants.
const (
	KindChallenge = "challenge"
	MaxSyncBody   = 8 << 10
	MaxAppVersion = 64

	// Inherited from ln-unseal version 1, unchanged.
	UnsealProtocol   = "ln-unseal"
	DomainUnsealAAD  = "LN-UNSEAL-AAD-v1"
	InfoUnsealReq    = "ln-unseal-request-v1"
	OperationFetch   = "fetch_export"
	MaxChallengeDoc  = 1024
	MaxUnsealRequest = 4096
	ChallengeLife    = 90 * time.Second
	ProcessingLimit  = 13*time.Minute + 30*time.Second
)

// ChallengeKeys is the member order ln-unseal version 1 freezes for the standalone challenge.
var ChallengeKeys = []string{"unseal_protocol", "unseal_version", "connector_id", "recipient_id", "unlock_slot_id",
	"storage_key_epoch", "boot_id", "challenge_id", "challenge", "unseal_public_key", "expires_at"}

// RequestKeys is the member order ln-unseal version 1 freezes for the activation request.
var RequestKeys = []string{"unseal_protocol", "unseal_version", "connector_id", "recipient_id", "unlock_slot_id",
	"storage_key_epoch", "boot_id", "challenge_id", "challenge", "expires_at", "operation", "encapsulated_key",
	"ciphertext"}

// Challenge is one unlock challenge. In Bridge, BootID names the challenge key: a new key, a new id.
type Challenge struct {
	ConnectorID, RecipientID, UnlockSlotID string
	Epoch                                  uint64
	BootID, ChallengeID, Nonce             []byte // 32 bytes each
	PublicKey                              []byte // 65 bytes, made for this challenge only
	ExpiresAt                              time.Time
}

func (c Challenge) Doc() []byte {
	return Canon(Ordered{Keys: ChallengeKeys, Vals: Obj{
		"unseal_protocol": UnsealProtocol, "unseal_version": 1, "connector_id": c.ConnectorID,
		"recipient_id": c.RecipientID, "unlock_slot_id": c.UnlockSlotID, "storage_key_epoch": c.Epoch,
		"boot_id": B64(c.BootID), "challenge_id": B64(c.ChallengeID), "challenge": B64(c.Nonce),
		"unseal_public_key": B64(c.PublicKey), "expires_at": RFC3339(c.ExpiresAt)}})
}

// ChallengeInner is the inner document of GET /v1/sync/challenge, signed with the bridge key.
func ChallengeInner(doc []byte) []byte {
	return Canon(Obj{"challenge": B64(doc), "kind": KindChallenge, "v": 1})
}

// UnsealAAD is the 188-byte AAD of the sealed request.
func (c Challenge) UnsealAAD() []byte {
	a := []byte(DomainUnsealAAD)
	a = append(a, RawUUID(c.ConnectorID)...)
	a = append(a, RawUUID(c.RecipientID)...)
	a = append(a, RawUUID(c.UnlockSlotID)...)
	a = binary.BigEndian.AppendUint64(a, c.Epoch)
	a = append(a, c.BootID...)
	a = append(a, c.ChallengeID...)
	a = append(a, c.Nonce...)
	a = binary.BigEndian.AppendUint64(a, uint64(c.ExpiresAt.Unix())) //nolint:gosec // challenge times are after 1970
	return append(a, OperationFetch...)
}

// UnsealPlaintext is the canonical plaintext. Bridge takes acknowledgements only through the signed
// acknowledgement route, so the list is always empty: 109 bytes.
func UnsealPlaintext(cred []byte) []byte {
	return []byte(`{"v":1,"device_unlock_credential":"` + B64(cred) + `","acknowledged_export_ids":[]}`)
}

// RequestDoc is the ln-unseal version 1 activation request, unchanged.
func (c Challenge) RequestDoc(enc, ct []byte) []byte {
	return Canon(Ordered{Keys: RequestKeys, Vals: Obj{
		"unseal_protocol": UnsealProtocol, "unseal_version": 1, "connector_id": c.ConnectorID,
		"recipient_id": c.RecipientID, "unlock_slot_id": c.UnlockSlotID, "storage_key_epoch": c.Epoch,
		"boot_id": B64(c.BootID), "challenge_id": B64(c.ChallengeID), "challenge": B64(c.Nonce),
		"expires_at": RFC3339(c.ExpiresAt), "operation": OperationFetch, "encapsulated_key": B64(enc),
		"ciphertext": B64(ct)}})
}

// SyncBody is the body of POST /v1/sync: the request's exact bytes, and the app's version.
func SyncBody(appVersion string, requestDoc []byte) []byte {
	return Canon(Obj{"app_version": appVersion, "request": B64(requestDoc)})
}

// ValidAppVersion is 1 to 64 bytes of plain text. Bridge compares it for equality and nothing else.
func ValidAppVersion(s string) bool { return len(s) >= 1 && len(s) <= MaxAppVersion && PlainText(s) }

// Verdicts of the phone's check of a challenge answer, after the signed-document errors.
var (
	ErrChallengeMalformed = errors.New("challenge.malformed")
	ErrChallengeForeign   = errors.New("challenge.foreign")
	ErrChallengeOlder     = errors.New("challenge.older_epoch")
	ErrChallengeExpired   = errors.New("challenge.expired")
)

// PhoneState is what the phone stored at pairing and since.
type PhoneState struct {
	BridgeKey                              []byte
	ConnectorID, RecipientID, UnlockSlotID string
	HighestEpoch                           uint64
}

// CheckChallenge is the phone's reader. It runs before Face ID; nothing in the answer reaches the user
// or the Keychain unless every check passes.
func CheckChallenge(st PhoneState, envelope []byte, now time.Time) (Challenge, error) {
	in, _, err := OpenDocument(st.BridgeKey, envelope, KindChallenge)
	if err != nil {
		return Challenge{}, err
	}
	if !Members(in, "challenge", "kind", "v") {
		return Challenge{}, ErrChallengeMalformed
	}
	dt, _ := Str(in, "challenge")
	doc, ok := UnB64Any(dt)
	if !ok {
		return Challenge{}, ErrChallengeMalformed
	}
	o, err := ParseOrdered(doc, MaxChallengeDoc, ChallengeKeys)
	if err != nil {
		return Challenge{}, ErrChallengeMalformed
	}
	var c Challenge
	p, _ := Str(o, "unseal_protocol")
	v, okV := U64(o, "unseal_version")
	c.ConnectorID, _ = Str(o, "connector_id")
	c.RecipientID, _ = Str(o, "recipient_id")
	c.UnlockSlotID, _ = Str(o, "unlock_slot_id")
	epoch, okE := U64(o, "storage_key_epoch")
	c.Epoch = epoch
	get := func(k string, n int) []byte {
		s, _ := Str(o, k)
		b, ok := UnB64(s, n)
		if !ok || allZero(b) {
			return nil
		}
		return b
	}
	c.BootID, c.ChallengeID, c.Nonce, c.PublicKey = get("boot_id", 32), get("challenge_id", 32), get("challenge", 32),
		get("unseal_public_key", 65)
	exp, _ := Str(o, "expires_at")
	t, okT := ParseRFC3339(exp)
	c.ExpiresAt = t
	if p != UnsealProtocol || !okV || v != 1 || !okE || !okT || c.BootID == nil || c.ChallengeID == nil ||
		c.Nonce == nil || c.PublicKey == nil || !ValidP256(B64(c.PublicKey)) {
		return Challenge{}, ErrChallengeMalformed
	}
	if c.ConnectorID != st.ConnectorID || c.RecipientID != st.RecipientID || c.UnlockSlotID != st.UnlockSlotID {
		return Challenge{}, ErrChallengeForeign
	}
	if c.Epoch < st.HighestEpoch {
		return Challenge{}, ErrChallengeOlder
	}
	if !now.Before(c.ExpiresAt) {
		return Challenge{}, ErrChallengeExpired
	}
	return c, nil
}

// ---- jobs

// Job vocabularies. Declaration order is normative.
var (
	JobStates = []string{"queued", "running", "delivery_ready", "no_changes", "failed"}

	FailureClasses = []string{"none", "bank_attention_required", "provider_unavailable", "provider_rate_limited",
		"bridge_rate_limited", "fetch_incomplete", "delivery_open", "disk_full", "rotation_owed",
		"builds_paused", "restored_copy", "interrupted", "internal"}

	Actions = []string{"none", "retry_later", "import_waiting", "open_bridge_admin", "free_disk_space",
		"update_software", "re_pair", "check_bridge"}

	ActionFor = map[string]string{
		"none": "none", "bank_attention_required": "open_bridge_admin", "provider_unavailable": "retry_later",
		"provider_rate_limited": "retry_later", "bridge_rate_limited": "retry_later", "fetch_incomplete": "retry_later",
		"delivery_open": "import_waiting", "disk_full": "free_disk_space", "rotation_owed": "check_bridge",
		"builds_paused": "update_software", "restored_copy": "re_pair", "interrupted": "retry_later",
		"internal": "check_bridge",
	}

	// Precedence picks one class when several were seen, most severe first.
	Precedence = []string{"internal", "restored_copy", "rotation_owed", "disk_full", "builds_paused", "delivery_open",
		"bank_attention_required", "fetch_incomplete", "bridge_rate_limited", "provider_rate_limited",
		"provider_unavailable", "interrupted", "none"}

	// WarningClasses may ride on delivery_ready: the batches are valid and must be imported, and another
	// sync is needed. Every other class appears only with failed, and none only with delivery_ready or
	// no_changes.
	WarningClasses = []string{"bank_attention_required", "provider_unavailable", "provider_rate_limited",
		"bridge_rate_limited", "fetch_incomplete"}
)

// Select applies the precedence.
func Select(seen []string) string {
	for _, p := range Precedence {
		for _, s := range seen {
			if s == p {
				return p
			}
		}
	}
	return "none"
}

// AcceptedBody is the 202 answer to POST /v1/sync.
func AcceptedBody(jobID string, expires time.Time) []byte {
	return Canon(Obj{"expires_at": RFC3339(expires), "job_id": jobID, "state": "queued"})
}

// StatusBody is the answer to GET /v1/sync/{job}.
func StatusBody(jobID, state, class string, deliveryID any, terminal any) []byte {
	return Canon(Obj{"action": ActionFor[class], "delivery_id": deliveryID, "failure_class": class, "job_id": jobID,
		"state": state, "terminal_at": terminal})
}

var ErrStatus = errors.New("status.invalid")

// CheckStatus is the phone's reader of a job status.
func CheckStatus(b []byte) error {
	o, err := ParseCanonical(b, 2048)
	if err != nil || !Members(o, "action", "delivery_id", "failure_class", "job_id", "state", "terminal_at") {
		return ErrStatus
	}
	state, _ := Str(o, "state")
	class, _ := Str(o, "failure_class")
	action, _ := Str(o, "action")
	job, _ := Str(o, "job_id")
	if !in(JobStates, state) || !in(FailureClasses, class) || ActionFor[class] != action || !ValidUUID(job) {
		return ErrStatus
	}
	terminal := state != "queued" && state != "running"
	switch t := o["terminal_at"].(type) {
	case nil:
		if terminal {
			return ErrStatus
		}
	case string:
		if _, ok := ParseRFC3339(t); !ok || !terminal {
			return ErrStatus
		}
	default:
		return ErrStatus
	}
	switch d := o["delivery_id"].(type) {
	case nil:
		if state == "delivery_ready" {
			return ErrStatus
		}
	case string:
		if !ValidUUID(d) || state != "delivery_ready" {
			return ErrStatus
		}
	default:
		return ErrStatus
	}
	switch state {
	case "queued", "running", "no_changes":
		if class != "none" {
			return ErrStatus
		}
	case "delivery_ready":
		if class != "none" && !in(WarningClasses, class) {
			return ErrStatus
		}
	case "failed":
		if class == "none" {
			return ErrStatus
		}
	}
	return nil
}

func in(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ---- errors

// APIError is one error code with its status.
type APIError struct {
	Code   string
	Status int
}

// APIErrors is the closed list of error codes on the phone API (port 8787).
var APIErrors = []APIError{
	{"invalid_request", 400},
	{"unauthorized", 401},
	{"pairing_refused", 401},
	{"forbidden_host", 403},
	{"not_found", 404},
	{"job_not_found", 404},
	{"pairing_not_open", 404},
	{"method_not_allowed", 405},
	{"bridge_busy", 409},
	{"idempotency_conflict", 409},
	{"out_of_order", 409},
	{"statement_conflict", 409},
	{"challenge_expired", 410},
	{"payload_too_large", 413},
	{"range_not_satisfiable", 416},
	{"rate_limited", 429},
	{"internal_error", 500},
	{"unavailable", 503},
	{"insufficient_storage", 507},
}
