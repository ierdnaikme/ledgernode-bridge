// Package jobs holds front's job records (spec/unlock.md, section 9): one file per sync job in
// /data/jobs/, written durably before front answers 202 and kept for a day. Front answers retries and
// GET /v1/sync/{job_id} from them, also after the vault has closed.
package jobs

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Format is a record file's format version.
const Format = 1

// Keep is how long a record is kept after its last change.
const Keep = 24 * time.Hour

// suffix names record files: <job_id>.job.
const suffix = ".job"

// maxRecord caps a record file before it is parsed.
const maxRecord = 4 << 10

var (
	// ErrConflict: the idempotency key was used with another body (409 idempotency_conflict).
	ErrConflict = errors.New("jobs: the idempotency key was used with another body")
	// ErrNoRoom: the record could not be stored for want of room (507 insufficient_storage).
	ErrNoRoom = errors.New("jobs: no room to store the job record")
)

// Record is one job's record.
type Record struct {
	JobID          wire.UUID
	RecipientID    wire.UUID
	IdempotencyKey wire.UUID
	BodySHA256     []byte // of the sync request's exact body
	State          api.State
	Class          api.Class
	DeliveryID     wire.UUID // set exactly in delivery_ready
	AcceptedAt     time.Time
	ExpiresAt      time.Time // the hard limit of the work, as the 202 said
	TerminalAt     time.Time // zero while queued or running
}

// Accepted is the 202 answer of the record's job, byte for byte the same every time.
func (r *Record) Accepted() []byte { return api.AcceptedBody(r.JobID, r.ExpiresAt) }

// Status is the job's status (spec/api.md, section 3).
func (r *Record) Status() api.Status {
	return api.Status{JobID: r.JobID, State: r.State, Class: r.Class, DeliveryID: r.DeliveryID, TerminalAt: r.TerminalAt}
}

func (r *Record) changedAt() time.Time {
	if !r.TerminalAt.IsZero() {
		return r.TerminalAt
	}
	return r.AcceptedAt
}

func (r *Record) encode() ([]byte, error) {
	if err := r.Status().Check(); err != nil {
		return nil, err
	}
	var delivery, terminal any
	if !r.DeliveryID.IsZero() {
		delivery = r.DeliveryID.String()
	}
	if !r.TerminalAt.IsZero() {
		terminal = wire.FormatTime(r.TerminalAt)
	}
	return wire.Marshal(wire.Object{
		"accepted_at": wire.FormatTime(r.AcceptedAt), "body_sha256": wire.B64(r.BodySHA256),
		"delivery_id": delivery, "expires_at": wire.FormatTime(r.ExpiresAt), "failure_class": string(r.Class),
		"format": Format, "idempotency_key": r.IdempotencyKey.String(), "job_id": r.JobID.String(),
		"recipient_id": r.RecipientID.String(), "state": string(r.State), "terminal_at": terminal,
	})
}

func decode(b []byte) (*Record, error) {
	o, err := wire.Parse(b, maxRecord)
	if err != nil || !o.Exact("accepted_at", "body_sha256", "delivery_id", "expires_at", "failure_class", "format",
		"idempotency_key", "job_id", "recipient_id", "state", "terminal_at") {
		return nil, errors.New("jobs: not a job record")
	}
	if f, ok := o.Int("format"); !ok || f != Format {
		return nil, errors.New("jobs: another record format")
	}
	var r Record
	bad := false
	str := func(k string) string {
		s, ok := o.Str(k)
		bad = bad || !ok
		return s
	}
	uuid := func(k string) wire.UUID {
		u, err := wire.ParseUUID(str(k))
		bad = bad || err != nil
		return u
	}
	tm := func(k string) time.Time {
		t, err := wire.ParseTime(str(k))
		bad = bad || err != nil
		return t
	}
	r.JobID, r.RecipientID, r.IdempotencyKey = uuid("job_id"), uuid("recipient_id"), uuid("idempotency_key")
	r.BodySHA256, err = wire.UnB64(str("body_sha256"), 32)
	bad = bad || err != nil
	r.State, r.Class = api.State(str("state")), api.Class(str("failure_class"))
	r.AcceptedAt, r.ExpiresAt = tm("accepted_at"), tm("expires_at")
	if !o.IsNull("delivery_id") {
		r.DeliveryID = uuid("delivery_id")
	}
	if !o.IsNull("terminal_at") {
		r.TerminalAt = tm("terminal_at")
	}
	if bad {
		return nil, errors.New("jobs: a malformed job record")
	}
	return &r, r.Status().Check()
}

// Store is front's set of job records.
type Store struct {
	dir string

	mu      sync.Mutex
	records map[wire.UUID]*Record
}

// Open reads the records in dir, making it if needed. Records older than a day are deleted. A job
// that was not over is over now: front starts only with the container, so no vault process runs its
// job any more, and it is marked failed with interrupted.
func Open(dir string, now time.Time) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("jobs: %w", err)
	}
	s := &Store{dir: dir, records: map[wire.UUID]*Record{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("jobs: %w", err)
	}
	for _, e := range entries {
		name := e.Name()
		path := filepath.Join(dir, name)
		if strings.HasPrefix(name, durable.TempPrefix) {
			_ = os.Remove(path)
			continue
		}
		if !strings.HasSuffix(name, suffix) {
			continue
		}
		b, err := os.ReadFile(path) //nolint:gosec // a file of front's own directory
		if err != nil {
			return nil, fmt.Errorf("jobs: %w", err)
		}
		r, err := decode(b)
		if err != nil || name != r.JobID.String()+suffix {
			// Unreadable: it can answer nothing, and a day is the most it would have been kept.
			_ = os.Remove(path)
			continue
		}
		s.records[r.JobID] = r
	}
	if err := s.Interrupt(now); err != nil {
		return nil, err
	}
	s.Prune(now)
	return s, nil
}

func (s *Store) path(id wire.UUID) string { return filepath.Join(s.dir, id.String()+suffix) }

func (s *Store) writeLocked(r *Record) error {
	b, err := r.encode()
	if err != nil {
		return err
	}
	if err := durable.WriteFile("job record", s.path(r.JobID), b, 0o600); err != nil {
		if durable.IsNoRoom(err) {
			return errors.Join(ErrNoRoom, err)
		}
		return err
	}
	return nil
}

// Find returns the pairing's record for an idempotency key. The same key with another body is
// ErrConflict. A record past its day is deleted first, even if nothing was added since.
func (s *Store) Find(recipient, key wire.UUID, bodySHA256 []byte, now time.Time) (*Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	for _, r := range s.records {
		if r.RecipientID == recipient && r.IdempotencyKey == key {
			if subtle.ConstantTimeCompare(r.BodySHA256, bodySHA256) != 1 {
				return nil, ErrConflict
			}
			c := *r
			return &c, nil
		}
	}
	return nil, nil
}

// Running returns a job that is not over, if any.
func (s *Store) Running() (*Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.records {
		if !r.State.Terminal() {
			c := *r
			return &c, true
		}
	}
	return nil, false
}

// Get returns a pairing's job. A record past its day is deleted first, even if nothing was added
// since.
func (s *Store) Get(recipient, job wire.UUID, now time.Time) (*Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	r := s.records[job]
	if r == nil || r.RecipientID != recipient {
		return nil, false
	}
	c := *r
	return &c, true
}

// Add stores a new record durably, state queued.
func (s *Store) Add(r Record) error {
	if r.State != api.Queued || r.Class != api.None {
		return errors.New("jobs: a new job is queued")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writeLocked(&r); err != nil {
		return err
	}
	s.records[r.JobID] = &r
	s.pruneLocked(r.AcceptedAt)
	return nil
}

// Update records a job's new state. A job that is over changes no more, and a state the table
// forbids is refused.
func (s *Store) Update(job wire.UUID, state api.State, class api.Class, delivery wire.UUID, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.records[job]
	if r == nil {
		return fmt.Errorf("jobs: no job %s", job)
	}
	if r.State.Terminal() {
		return nil
	}
	n := *r
	n.State, n.Class, n.DeliveryID = state, class, delivery
	if state.Terminal() {
		n.TerminalAt = now
	}
	if err := s.writeLocked(&n); err != nil {
		return err
	}
	*r = n
	return nil
}

// Interrupt ends every job that is not over with failed and interrupted: its vault process is gone.
func (s *Store) Interrupt(now time.Time) error {
	s.mu.Lock()
	var open []wire.UUID
	for id, r := range s.records {
		if !r.State.Terminal() {
			open = append(open, id)
		}
	}
	s.mu.Unlock()
	var errs []error
	for _, id := range open {
		errs = append(errs, s.Update(id, api.Failed, api.Interrupted, wire.UUID{}, now))
	}
	return errors.Join(errs...)
}

// Prune deletes the records whose last change is more than a day old.
func (s *Store) Prune(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
}

func (s *Store) pruneLocked(now time.Time) {
	for id, r := range s.records {
		if r.State.Terminal() && now.Sub(r.changedAt()) > Keep {
			if err := os.Remove(s.path(id)); err == nil || errors.Is(err, os.ErrNotExist) {
				delete(s.records, id)
			}
		}
	}
}

// IDs lists the jobs held, for tests and status.
func (s *Store) IDs() []wire.UUID {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []wire.UUID
	for id := range s.records {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b wire.UUID) int { return strings.Compare(a.String(), b.String()) })
	return ids
}
