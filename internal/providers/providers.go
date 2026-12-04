// Package providers builds the bank providers' services on an open vault's database, for the admin
// page and for a sync alike. Everything they keep, their keys and secrets included, lives in that
// database; a service lasts as long as the open.
package providers

import (
	"database/sql"
	"net/http"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
	"github.com/ierdnaikme/ledgernode-bridge/internal/fetch"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gocardless"
	"github.com/ierdnaikme/ledgernode-bridge/internal/keys"
)

// Config is what the services need besides the database.
type Config struct {
	// PhoneHost is LNB_PHONE_HOST: the banks send the browser back to https://<PhoneHost>.
	PhoneHost string
	// EnableBankingAPI and GoCardlessAPI are the APIs' base URLs; empty is the provider's own. Only
	// tests set them.
	EnableBankingAPI string
	GoCardlessAPI    string
	// HTTPClient carries the requests; nil uses each client's own, with its timeouts.
	HTTPClient *http.Client
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// EnableBankingKeyBits is the size of the key the Enable Banking page makes; zero is 4096. Only
	// tests set it.
	EnableBankingKeyBits int
	// GoCardlessSandbox is LNB_GOCARDLESS_SANDBOX: GoCardless's synthetic bank is listed and can be
	// connected.
	GoCardlessSandbox bool
}

// CallbackBase is the address the banks send the browser back to, without a path.
func (c Config) CallbackBase() string { return "https://" + c.PhoneHost }

// Set is the services of one open vault. Close it before the vault closes.
type Set struct {
	EnableBanking *eb.Service
	GoCardless    *gocardless.Service
	Lifecycle     *banking.Lifecycle
}

// Close waits for the best-effort deletions a service started in the background, so none outlives
// the open that started it.
func (s *Set) Close() { s.GoCardless.Wait() }

// New builds the services on db.
func New(db *sql.DB, cfg Config) (*Set, error) {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	lifecycle := banking.NewLifecycle(db, now)
	ebs, err := eb.NewService(db, "", eb.Config{
		Now:             now,
		APIBaseURL:      cfg.EnableBankingAPI,
		HTTPClient:      cfg.HTTPClient,
		KeyStore:        keys.NewProtectedEnableBankingKeys(db, now),
		Lifecycle:       lifecycle,
		CallbackBaseURL: cfg.CallbackBase(),
		KeyBits:         cfg.EnableBankingKeyBits,
	})
	if err != nil {
		return nil, err
	}
	gcs := gocardless.NewService(db, gocardless.Config{
		Now:             now,
		APIBaseURL:      cfg.GoCardlessAPI,
		HTTPClient:      cfg.HTTPClient,
		Lifecycle:       lifecycle,
		CallbackBaseURL: cfg.CallbackBase(),
		AllowSandbox:    cfg.GoCardlessSandbox,
	})
	return &Set{EnableBanking: ebs, GoCardless: gcs, Lifecycle: lifecycle}, nil
}

// Sources are the transaction sources a sync fetches from, on the open vault's database. The
// GoCardless source has Set.Close's Wait; the sync calls it before the vault closes.
func Sources(db *sql.DB, cfg Config) (fetch.TransactionSource, fetch.GoCardlessSource, error) {
	set, err := New(db, cfg)
	if err != nil {
		return nil, nil, err
	}
	return set.EnableBanking, set.GoCardless, nil
}
