package front

import (
	"encoding/binary"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/jobs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Syncs is front's part of a sync (spec/unlock.md, sections 8 and 9; api.md, section 3).
type Syncs struct {
	Vault Caller
	Jobs  *jobs.Store
	Log   *log.Logger
	Now   func() time.Time
	// Kill ends the vault process. Front calls it when a job outlives its hard limit by a grace: the
	// job is then interrupted.
	Kill func()

	// admit runs one admission at a time, so two requests never pass the record checks together.
	admit sync.Mutex
}

func (s *Syncs) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Syncs) logf(format string, a ...any) {
	if s.Log != nil {
		s.Log.Printf(format, a...)
	}
}

// Post is POST /v1/sync. The token, the marker and the signature were checked before it runs. Then,
// in order: the idempotency key and the body's form; the job record (the same key and body answer the
// first 202 again, another body 409); a running job (409 bridge_busy); the vault process's three steps;
// the record stored durably (507 without room); the "go"; 202.
func (s *Syncs) Post() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		phone := PhoneOf(r)
		key, err := wire.ParseUUID(r.Header.Get("Idempotency-Key"))
		if err != nil || len(r.Header.Values("Idempotency-Key")) != 1 {
			WriteError(w, api.InvalidRequest)
			return
		}
		body := Body(r)
		if _, err := unlock.ParseSyncBody(body); err != nil {
			WriteError(w, api.InvalidRequest)
			return
		}
		digest := wire.SHA256(body)

		s.admit.Lock()
		defer s.admit.Unlock()
		rec, err := s.Jobs.Find(phone.RecipientID, key, digest, s.now())
		switch {
		case errors.Is(err, jobs.ErrConflict):
			WriteError(w, api.IdempotencyConflict)
			return
		case rec != nil:
			// A retry after a lost answer: the first answer, byte for byte, whatever the job's state.
			writeJSON(w, http.StatusAccepted, rec.Accepted())
			return
		}
		if _, running := s.Jobs.Running(); running {
			WriteError(w, api.BridgeBusy)
			return
		}

		job := wire.NewUUID()
		msg := append(append(job.Bytes(), phone.RecipientID.Bytes()...), body...)
		m, err := s.Vault.Call(r.Context(), link.Message{Kind: vaultproc.KindSyncApprove, Body: msg}, true)
		if err != nil {
			s.logf("sync: %v", err)
			WriteError(w, api.Unavailable)
			return
		}
		switch m.Kind {
		case vaultproc.KindSyncApproved:
		case vaultproc.KindChallengeExpired:
			WriteError(w, api.ChallengeExpired)
			return
		case vaultproc.KindUnauthorized:
			WriteError(w, api.Unauthorized)
			return
		case vaultproc.KindBusy:
			WriteError(w, api.BridgeBusy)
			return
		default:
			s.logf("sync: the vault process answered %q: %s", m.Kind, m.Body)
			WriteError(w, api.Unavailable)
			return
		}
		if len(m.Body) != 8 {
			s.drop(r, job)
			WriteError(w, api.InternalError)
			return
		}
		expires := time.Unix(int64(binary.BigEndian.Uint64(m.Body)), 0).UTC() //nolint:gosec // a time Bridge made
		now := s.now()
		err = s.Jobs.Add(jobs.Record{JobID: job, RecipientID: phone.RecipientID, IdempotencyKey: key, BodySHA256: digest,
			State: api.Queued, Class: api.None, AcceptedAt: now, ExpiresAt: expires})
		if err != nil {
			s.drop(r, job)
			if errors.Is(err, jobs.ErrNoRoom) {
				WriteError(w, api.InsufficientStorage)
				return
			}
			s.logf("sync: store the job record: %v", err)
			WriteError(w, api.InternalError)
			return
		}
		// The record is stored: now the vault process may run what the phone approved.
		g, err := s.Vault.Call(r.Context(), link.Message{Kind: vaultproc.KindSyncGo, Body: job.Bytes()}, false)
		if err != nil || g.Kind != vaultproc.KindSyncGo {
			s.logf("sync: go: %v %s", err, g.Body)
			_ = s.Jobs.Update(job, api.Failed, api.Interrupted, wire.UUID{}, s.now())
		} else {
			s.watch(job, phone.RecipientID, expires)
		}
		writeJSON(w, http.StatusAccepted, api.AcceptedBody(job, expires))
	})
}

// overrun is how long a job may outlive its hard limit before front kills its vault process: the
// vault process ends the job's work at the limit itself, so this is only for one that doesn't.
const overrun = 30 * time.Second

// watch kills the vault process if the job is not over a grace after its hard limit.
func (s *Syncs) watch(job, recipient wire.UUID, expires time.Time) {
	if s.Kill == nil {
		return
	}
	time.AfterFunc(expires.Sub(s.now())+overrun, func() {
		if rec, ok := s.Jobs.Get(recipient, job, s.now()); ok && !rec.State.Terminal() {
			s.logf("sync: job %s outlived its limit; ending the vault process", job)
			s.Kill()
		}
	})
}

func (s *Syncs) drop(r *http.Request, job wire.UUID) {
	if _, err := s.Vault.Call(r.Context(), link.Message{Kind: vaultproc.KindSyncDrop, Body: job.Bytes()}, false); err != nil {
		s.logf("sync: drop: %v", err)
	}
}

// Status is GET /v1/sync/{job_id}, from the record, also after the vault has closed, for a day.
func (s *Syncs) Status() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := wire.ParseUUID(r.PathValue("job_id"))
		if err != nil {
			WriteError(w, api.JobNotFound)
			return
		}
		rec, ok := s.Jobs.Get(PhoneOf(r).RecipientID, id, s.now())
		if !ok {
			WriteError(w, api.JobNotFound)
			return
		}
		b, err := rec.Status().Body()
		if err != nil {
			s.logf("sync: status of %s: %v", id, err)
			WriteError(w, api.InternalError)
			return
		}
		writeJSON(w, http.StatusOK, b)
	})
}

// OnJob records a job state the vault process reports. It returns false for another message.
func (s *Syncs) OnJob(m link.Message) bool {
	if m.Kind != vaultproc.KindJob {
		return false
	}
	id, res, err := vaultproc.DecodeJob(m.Body)
	if err == nil {
		err = s.Jobs.Update(id, res.State, res.Class, res.Delivery, s.now())
	}
	if err != nil {
		s.logf("sync: job state: %v", err)
	}
	return true
}

// VaultEnded marks every job that is not over as failed and interrupted: its vault process is gone.
func (s *Syncs) VaultEnded() {
	if err := s.Jobs.Interrupt(s.now()); err != nil {
		s.logf("sync: %v", err)
	}
}
