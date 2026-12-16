package vaultproc

import (
	"context"
	"encoding/binary"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Messages of a sync (spec/unlock.md, sections 8 and 9).
const (
	// KindSyncApprove: front passes a sync request that passed its own checks. Body: the job id front
	// chose (16 bytes), the recipient it authenticated (16 bytes), then the sync body. Answers:
	// KindSyncApproved (body: the work's hard limit, 8 bytes of Unix seconds), KindChallengeExpired,
	// KindUnauthorized, KindBusy or KindError.
	KindSyncApprove      = "sync-approve"
	KindSyncApproved     = "sync-approved"
	KindChallengeExpired = "challenge-expired"
	KindBusy             = "busy"
	// KindSyncGo: front has stored the job record; run the job. Body: the job id. Front says when,
	// never what: a job the phone didn't approve runs nothing.
	KindSyncGo = "sync-go"
	// KindSyncDrop: front could not store the record; forget the approval. Body: the job id.
	KindSyncDrop = "sync-drop"
	// KindJob: the vault process tells front a job's state (body: canonical JSON).
	KindJob = "job"
)

// MaxSignedFailures is how many failed unlocks with a valid signature end a challenge.
const MaxSignedFailures = 5

// Job is one approved sync, as the runner gets it.
type Job struct {
	ID         wire.UUID
	Recipient  wire.UUID
	Credential []byte // the device unlock credential; the runner must not keep it
	AppVersion string
	Deadline   time.Time
}

// Result is how a job ended.
type Result struct {
	State    api.State
	Class    api.Class
	Delivery wire.UUID
}

// Runner runs an approved job inside the work's context and says how it ended.
type Runner func(ctx context.Context, job Job) Result

// Notifier tells front something (Server.Notify).
type Notifier interface {
	Notify(kind string, body []byte) error
}

type approval struct {
	job  Job
	work *Work
}

// Syncs admits and runs syncs in the vault process.
type Syncs struct {
	root       vaultfs.Root
	life       *Life
	challenges *Challenges
	run        Runner
	notify     Notifier
	log        *log.Logger
	now        func() time.Time

	mu       sync.Mutex
	pending  map[wire.UUID]*approval
	failures map[*unlock.Challenge]int
}

// NewSyncs returns the sync service of a vault process.
func NewSyncs(root vaultfs.Root, life *Life, challenges *Challenges, run Runner, notify Notifier, logger *log.Logger) *Syncs {
	return &Syncs{root: root, life: life, challenges: challenges, run: run, notify: notify, log: logger, now: time.Now,
		pending: map[wire.UUID]*approval{}, failures: map[*unlock.Challenge]int{}}
}

// Handle answers KindSyncApprove, KindSyncGo and KindSyncDrop.
func (s *Syncs) Handle(m link.Message) link.Message {
	closeFile(m)
	switch m.Kind {
	case KindSyncApprove:
		return s.approve(m.Body)
	case KindSyncGo, KindSyncDrop:
		var id wire.UUID
		if len(m.Body) != len(id) {
			return link.Message{Kind: KindError, Body: []byte("malformed job id")}
		}
		copy(id[:], m.Body)
		if m.Kind == KindSyncDrop {
			s.drop(id)
			return link.Message{Kind: KindSyncDrop}
		}
		if !s.start(id) {
			return link.Message{Kind: KindError, Body: []byte("no such approved job")}
		}
		return link.Message{Kind: KindSyncGo}
	}
	return link.Message{Kind: KindError, Body: []byte("unknown message")}
}

var errBadCredential = errors.New("vaultproc: the credential opens nothing")

func (s *Syncs) approve(b []byte) link.Message {
	if len(b) < 32 {
		return link.Message{Kind: KindError, Body: []byte("malformed approval")}
	}
	var job, recipient wire.UUID
	copy(job[:], b[:16])
	copy(recipient[:], b[16:32])
	body, err := unlock.ParseSyncBody(b[32:])
	if err != nil {
		return link.Message{Kind: KindError, Body: []byte("malformed sync body")}
	}
	s.mu.Lock()
	busy := len(s.pending) > 0
	s.mu.Unlock()
	if busy || s.life.Running(KindSync) > 0 || s.life.SyncsHeld() {
		return link.Message{Kind: KindBusy}
	}
	// Step 1: the phone's current challenge, by its ids, with every cleartext value equal.
	req := body.Request
	ch, err := s.challenges.Find(recipient, req.BootID, req.ChallengeID)
	if errors.Is(err, ErrChallengeExpired) || (err == nil && !ch.Matches(req)) {
		return link.Message{Kind: KindChallengeExpired}
	}
	if errors.Is(err, ErrRetired) {
		return Refuse(err)
	}
	if err != nil {
		return s.internal(err)
	}
	// Step 2: the ciphertext opens with the challenge key to exactly the 109-byte form.
	cred, err := ch.OpenCredential(req)
	if err == nil {
		// Step 3: the device slot from the credential opens the root wrapper the gate lists.
		var g *gate.Gate
		if g, _, err = gate.Current(s.root); err != nil {
			wire.Wipe(cred)
			return s.internal(err)
		}
		if vault.CheckDevice(g, recipient, cred) != nil {
			err = errBadCredential
		}
	}
	if err != nil {
		wire.Wipe(cred)
		s.failed(recipient, ch)
		return link.Message{Kind: KindUnauthorized}
	}
	// Only a credential that opens the slot uses the challenge up.
	s.challenges.life.EndChallenge(recipient.String())
	s.mu.Lock()
	delete(s.failures, ch)
	s.mu.Unlock()
	w, err := s.life.Begin(KindSync, "sync")
	if err != nil {
		wire.Wipe(cred)
		var busyErr *BusyError
		if errors.As(err, &busyErr) {
			return link.Message{Kind: KindBusy}
		}
		return Refuse(err)
	}
	s.mu.Lock()
	s.pending[job] = &approval{job: Job{ID: job, Recipient: recipient, Credential: cred, AppVersion: body.AppVersion,
		Deadline: w.Deadline()}, work: w}
	s.mu.Unlock()
	// Without "go" the approval ends with the work's limit, and the credential with it.
	go func() {
		<-w.Done()
		s.mu.Lock()
		if a := s.pending[job]; a != nil && a.work == w {
			delete(s.pending, job)
			wire.Wipe(a.job.Credential)
		}
		s.mu.Unlock()
	}()
	return link.Message{Kind: KindSyncApproved, Body: binary.BigEndian.AppendUint64(nil, uint64(w.Deadline().Unix()))} //nolint:gosec // after 1970
}

// failed counts a failure with the phone's valid signature against the challenge; the fifth ends it.
func (s *Syncs) failed(recipient wire.UUID, ch *unlock.Challenge) {
	s.mu.Lock()
	s.failures[ch]++
	n := s.failures[ch]
	if n >= MaxSignedFailures {
		delete(s.failures, ch)
	}
	s.mu.Unlock()
	if n >= MaxSignedFailures {
		s.challenges.life.EndChallenge(recipient.String())
	}
}

func (s *Syncs) internal(err error) link.Message {
	if s.log != nil {
		s.log.Printf("sync: %v", err)
	}
	return link.Message{Kind: KindError, Body: []byte("internal")}
}

// start runs an approved job. It reports false for a job nobody approved.
func (s *Syncs) start(id wire.UUID) bool {
	s.mu.Lock()
	a := s.pending[id]
	delete(s.pending, id)
	s.mu.Unlock()
	if a == nil {
		return false
	}
	go s.runJob(a)
	return true
}

func (s *Syncs) drop(id wire.UUID) {
	s.mu.Lock()
	a := s.pending[id]
	delete(s.pending, id)
	s.mu.Unlock()
	if a != nil {
		wire.Wipe(a.job.Credential)
		a.work.End()
	}
}

func (s *Syncs) runJob(a *approval) {
	defer a.work.End()
	defer wire.Wipe(a.job.Credential)
	s.report(a.job.ID, Result{State: api.Running, Class: api.None})
	r := s.run(a.work.Context(), a.job)
	if !r.State.Terminal() || !api.Allowed(r.State, r.Class) {
		if s.log != nil {
			s.log.Printf("sync: the job ended as %s/%s, which the table forbids", r.State, r.Class)
		}
		r = Result{State: api.Failed, Class: api.Internal}
	}
	s.report(a.job.ID, r)
}

// report tells front a job's state.
func (s *Syncs) report(job wire.UUID, r Result) {
	if err := s.notify.Notify(KindJob, EncodeJob(job, r)); err != nil && s.log != nil {
		s.log.Printf("sync: tell front: %v", err)
	}
}

// EncodeJob is the body of KindJob.
func EncodeJob(job wire.UUID, r Result) []byte {
	var delivery any
	if !r.Delivery.IsZero() {
		delivery = r.Delivery.String()
	}
	return wire.MustMarshal(wire.Object{"delivery_id": delivery, "failure_class": string(r.Class), "job_id": job.String(),
		"state": string(r.State)})
}

// DecodeJob reads the body of KindJob.
func DecodeJob(b []byte) (wire.UUID, Result, error) {
	o, err := wire.Parse(b, 1024)
	if err != nil || !o.Exact("delivery_id", "failure_class", "job_id", "state") {
		return wire.UUID{}, Result{}, errors.New("vaultproc: malformed job message")
	}
	id, _ := o.Str("job_id")
	state, _ := o.Str("state")
	class, _ := o.Str("failure_class")
	job, err := wire.ParseUUID(id)
	if err != nil {
		return wire.UUID{}, Result{}, err
	}
	r := Result{State: api.State(state), Class: api.Class(class)}
	if !o.IsNull("delivery_id") {
		d, _ := o.Str("delivery_id")
		if r.Delivery, err = wire.ParseUUID(d); err != nil {
			return wire.UUID{}, Result{}, err
		}
	}
	return job, r, nil
}
