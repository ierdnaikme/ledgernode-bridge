package vaultproc

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"slices"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/fetch"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

// Banks returns the transaction sources a sync fetches from, built on the open vault's database, where
// the providers' keys and secrets are. A nil source fails its connections' attempts as not configured.
type Banks func(db *sql.DB, now time.Time) (fetch.TransactionSource, fetch.GoCardlessSource, error)

// SyncConfig is what running a sync needs besides the job.
type SyncConfig struct {
	Root          vaultfs.Root
	Banks         Banks
	BridgeVersion string
	Now           func() time.Time // nil: time.Now
	Log           *log.Logger
}

// NewRunner returns the runner of an approved sync (spec/storage.md, section 5; outbox.md): open the
// vault with the phone's credential, end what a reject left once a version changed, fetch, build the
// delivery, close. The job's state follows from what the fetch and the build saw, with the class
// precedence of spec/api.md, section 3.
func NewRunner(cfg SyncConfig) Runner {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	logf := func(format string, a ...any) {
		if cfg.Log != nil {
			cfg.Log.Printf(format, a...)
		}
	}
	return func(ctx context.Context, job Job) Result {
		fail := func(stage string, err error) Result {
			c := classOf(ctx, err)
			logf("sync: %s: %v", stage, err)
			return Result{State: api.Failed, Class: c}
		}
		s, err := vault.Open(ctx, cfg.Root, vault.Credential{Kind: unlock.KindDevice, Secret: job.Credential, RecipientID: job.Recipient}, now())
		if err != nil {
			return fail("open", err)
		}
		defer func() {
			if err := s.Close(); err != nil {
				logf("sync: close: %v", err)
			}
		}()
		if err := s.RotateError(); err != nil {
			logf("sync: the owed rotation didn't finish: %v", err)
		}
		if !s.RestoredCopy() {
			if _, err := s.EndLeftOut(ctx, cfg.BridgeVersion, job.AppVersion); err != nil {
				return fail("end what a reject left", err)
			}
		}
		var eb fetch.TransactionSource
		var gc fetch.GoCardlessSource
		if cfg.Banks != nil {
			if eb, gc, err = cfg.Banks(s.DB().DB, now()); err != nil {
				return fail("providers", err)
			}
			// A source with background work (GoCardless's deletions) ends it before the vault
			// closes the database it runs on.
			if w, ok := gc.(interface{ Wait() }); ok {
				defer w.Wait()
			}
		}
		out, err := s.Fetch(ctx, vault.FetchConfig{EnableBanking: eb, GoCardless: gc, Recipient: job.Recipient,
			Deadline: job.Deadline, Now: now})
		if err != nil {
			return fail("fetch", err)
		}
		class, deliver := out.DeliveryClass()
		if !deliver {
			// Blocked before any bank contact, or revoked while it ran.
			return Result{State: api.Failed, Class: out.Class}
		}
		if slices.Contains(out.Seen, api.Internal) {
			logf("sync: a bank's fetch failed inside Bridge; the Banks page shows which bank")
		}
		b, err := s.Build(ctx, job.Recipient, cfg.BridgeVersion, now())
		if err != nil {
			return fail("build", err)
		}
		switch {
		case b.Built:
			return Result{State: api.DeliveryReady, Class: class, Delivery: b.Delivery}
		case out.Class == api.None:
			return Result{State: api.NoChanges, Class: api.None}
		default:
			// Nothing new came, and not every bank was checked.
			return Result{State: api.Failed, Class: out.Class}
		}
	}
}

// classOf is the failure class of an error that ended a job: the job's own end is interrupted, a
// full disk disk_full, anything else internal (Bridge's log says what).
func classOf(ctx context.Context, err error) api.Class {
	switch {
	case ctx.Err() != nil:
		return api.Interrupted
	case durable.IsNoRoom(err) || errors.Is(err, durable.ErrNoRoom):
		return api.DiskFull
	default:
		return api.Internal
	}
}
