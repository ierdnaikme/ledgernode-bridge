// Package api holds the job vocabulary and the bodies of the phone API (spec/api.md, sections 3
// and 5).
package api

import (
	"slices"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// State is a job state.
type State string

// Job states, in their normative order.
const (
	Queued        State = "queued"
	Running       State = "running"
	DeliveryReady State = "delivery_ready"
	NoChanges     State = "no_changes"
	Failed        State = "failed"
)

// States lists the states in declaration order.
var States = []State{Queued, Running, DeliveryReady, NoChanges, Failed}

// Terminal reports a state after which nothing changes.
func (s State) Terminal() bool { return s != Queued && s != Running }

// Class is a failure class.
type Class string

// Failure classes, in their normative order.
const (
	None                  Class = "none"
	BankAttentionRequired Class = "bank_attention_required"
	ProviderUnavailable   Class = "provider_unavailable"
	ProviderRateLimited   Class = "provider_rate_limited"
	BridgeRateLimited     Class = "bridge_rate_limited"
	FetchIncomplete       Class = "fetch_incomplete"
	DeliveryOpen          Class = "delivery_open"
	DiskFull              Class = "disk_full"
	RotationOwed          Class = "rotation_owed"
	BuildsPaused          Class = "builds_paused"
	RestoredCopy          Class = "restored_copy"
	Interrupted           Class = "interrupted"
	Internal              Class = "internal"
)

// Classes lists the classes in declaration order.
var Classes = []Class{None, BankAttentionRequired, ProviderUnavailable, ProviderRateLimited, BridgeRateLimited,
	FetchIncomplete, DeliveryOpen, DiskFull, RotationOwed, BuildsPaused, RestoredCopy, Interrupted, Internal}

// Action is what the phone tells its user.
type Action string

// Actions, in their normative order.
const (
	ActionNone      Action = "none"
	RetryLater      Action = "retry_later"
	ImportWaiting   Action = "import_waiting"
	OpenBridgeAdmin Action = "open_bridge_admin"
	FreeDiskSpace   Action = "free_disk_space"
	UpdateSoftware  Action = "update_software"
	RePair          Action = "re_pair"
	CheckBridge     Action = "check_bridge"
)

// Actions lists the actions in declaration order.
var Actions = []Action{ActionNone, RetryLater, ImportWaiting, OpenBridgeAdmin, FreeDiskSpace, UpdateSoftware, RePair, CheckBridge}

var actionFor = map[Class]Action{
	None: ActionNone, BankAttentionRequired: OpenBridgeAdmin, ProviderUnavailable: RetryLater,
	ProviderRateLimited: RetryLater, BridgeRateLimited: RetryLater, FetchIncomplete: RetryLater,
	DeliveryOpen: ImportWaiting, DiskFull: FreeDiskSpace, RotationOwed: CheckBridge, BuildsPaused: UpdateSoftware,
	RestoredCopy: RePair, Interrupted: RetryLater, Internal: CheckBridge,
}

// ActionFor is the action of a class.
func ActionFor(c Class) Action { return actionFor[c] }

// Precedence picks one class when several were seen, first in this order.
var Precedence = []Class{Internal, RestoredCopy, RotationOwed, DiskFull, BuildsPaused, DeliveryOpen,
	BankAttentionRequired, FetchIncomplete, BridgeRateLimited, ProviderRateLimited, ProviderUnavailable, Interrupted, None}

// WarningClasses may ride on delivery_ready.
var WarningClasses = []Class{BankAttentionRequired, ProviderUnavailable, ProviderRateLimited, BridgeRateLimited, FetchIncomplete}

// Select returns the class to report of those seen.
func Select(seen []Class) Class {
	for _, p := range Precedence {
		if slices.Contains(seen, p) {
			return p
		}
	}
	return None
}

// Allowed reports whether a state may carry a class.
func Allowed(s State, c Class) bool {
	switch s {
	case Queued, Running, NoChanges:
		return c == None
	case DeliveryReady:
		return c == None || slices.Contains(WarningClasses, c)
	case Failed:
		return c != None && slices.Contains(Classes, c)
	}
	return false
}

// MaxStatusBody caps the status body.
const MaxStatusBody = 2 << 10

// ProcessingLimit is the hard limit of a sync job, never extended.
const ProcessingLimit = 13*time.Minute + 30*time.Second

// Status is one job's status.
type Status struct {
	JobID      wire.UUID
	State      State
	Class      Class
	DeliveryID wire.UUID // set exactly in delivery_ready
	TerminalAt time.Time // zero exactly while queued or running
}

// ErrStatusInvalid reports a status that breaks a rule of spec/api.md, section 3.
const ErrStatusInvalid wire.Name = "status.invalid"

// Check reports a combination the table forbids.
func (s Status) Check() error {
	if s.JobID.IsZero() || !slices.Contains(States, s.State) || !Allowed(s.State, s.Class) ||
		s.State.Terminal() == s.TerminalAt.IsZero() || (s.State == DeliveryReady) == s.DeliveryID.IsZero() {
		return ErrStatusInvalid
	}
	return nil
}

// Body is the canonical status body. It refuses to write a status the table forbids.
func (s Status) Body() ([]byte, error) {
	if err := s.Check(); err != nil {
		return nil, err
	}
	var delivery, terminal any
	if !s.DeliveryID.IsZero() {
		delivery = s.DeliveryID.String()
	}
	if !s.TerminalAt.IsZero() {
		terminal = wire.FormatTime(s.TerminalAt)
	}
	return wire.Marshal(wire.Object{
		"action": string(ActionFor(s.Class)), "delivery_id": delivery, "failure_class": string(s.Class),
		"job_id": s.JobID.String(), "state": string(s.State), "terminal_at": terminal,
	})
}

// ParseStatus reads a status body and checks it.
func ParseStatus(b []byte) (Status, error) {
	o, err := wire.Parse(b, MaxStatusBody)
	if err != nil || !o.Exact("action", "delivery_id", "failure_class", "job_id", "state", "terminal_at") {
		return Status{}, ErrStatusInvalid
	}
	var s Status
	job, _ := o.Str("job_id")
	state, _ := o.Str("state")
	class, _ := o.Str("failure_class")
	action, _ := o.Str("action")
	s.State, s.Class = State(state), Class(class)
	if s.JobID, err = wire.ParseUUID(job); err != nil || Action(action) != ActionFor(s.Class) || !slices.Contains(Classes, s.Class) {
		return Status{}, ErrStatusInvalid
	}
	if !o.IsNull("terminal_at") {
		t, _ := o.Str("terminal_at")
		if s.TerminalAt, err = wire.ParseTime(t); err != nil {
			return Status{}, ErrStatusInvalid
		}
	}
	if !o.IsNull("delivery_id") {
		d, _ := o.Str("delivery_id")
		if s.DeliveryID, err = wire.ParseUUID(d); err != nil {
			return Status{}, ErrStatusInvalid
		}
	}
	return s, s.Check()
}

// AcceptedBody is the 202 answer to POST /v1/sync.
func AcceptedBody(jobID wire.UUID, expiresAt time.Time) []byte {
	return wire.MustMarshal(wire.Object{"expires_at": wire.FormatTime(expiresAt), "job_id": jobID.String(), "state": string(Queued)})
}

// Code is an error code of the phone API.
type Code string

// The closed list of error codes.
const (
	InvalidRequest      Code = "invalid_request"
	Unauthorized        Code = "unauthorized"
	PairingRefused      Code = "pairing_refused"
	ForbiddenHost       Code = "forbidden_host"
	NotFound            Code = "not_found"
	JobNotFound         Code = "job_not_found"
	PairingNotOpen      Code = "pairing_not_open"
	MethodNotAllowed    Code = "method_not_allowed"
	BridgeBusy          Code = "bridge_busy"
	IdempotencyConflict Code = "idempotency_conflict"
	OutOfOrder          Code = "out_of_order"
	StatementConflict   Code = "statement_conflict"
	ChallengeExpired    Code = "challenge_expired"
	PayloadTooLarge     Code = "payload_too_large"
	RangeNotSatisfiable Code = "range_not_satisfiable"
	RateLimited         Code = "rate_limited"
	InternalError       Code = "internal_error"
	Unavailable         Code = "unavailable"
	InsufficientStorage Code = "insufficient_storage"
)

var statusOf = map[Code]int{
	InvalidRequest: 400, Unauthorized: 401, PairingRefused: 401, ForbiddenHost: 403, NotFound: 404,
	JobNotFound: 404, PairingNotOpen: 404, MethodNotAllowed: 405, BridgeBusy: 409, IdempotencyConflict: 409,
	OutOfOrder: 409, StatementConflict: 409, ChallengeExpired: 410, PayloadTooLarge: 413,
	RangeNotSatisfiable: 416, RateLimited: 429, InternalError: 500, Unavailable: 503, InsufficientStorage: 507,
}

// Codes lists every code.
var Codes = []Code{InvalidRequest, Unauthorized, PairingRefused, ForbiddenHost, NotFound, JobNotFound,
	PairingNotOpen, MethodNotAllowed, BridgeBusy, IdempotencyConflict, OutOfOrder, StatementConflict,
	ChallengeExpired, PayloadTooLarge, RangeNotSatisfiable, RateLimited, InternalError, Unavailable, InsufficientStorage}

// Status is the HTTP status of a code.
func (c Code) Status() int { return statusOf[c] }

// Body is {"error":"<code>"}.
func (c Code) Body() []byte { return wire.MustMarshal(wire.Object{"error": string(c)}) }
