package adminweb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
)

// The admin session's lengths, in minutes (spec/operations.md, section 3). The owner may shorten
// them; the whole length never passes the spec's hour.
const (
	idleMinutesKey  = "admin_idle_minutes"
	totalMinutesKey = "admin_total_minutes"

	defaultIdleMinutes        = 15
	defaultTotalMinutes       = 60
	minIdleMinutes            = 5
	minTotalMinutes           = 15
	maxTotalMinutes           = 60
	defaultInitialHistoryDays = 90
	minInitialHistoryDays     = 1
	maxInitialHistoryDays     = state.MaximumFetchHistory
)

// adminSettings are the settings page's values, stored in the vault.
type adminSettings struct {
	IdleMinutes        int
	TotalMinutes       int
	InitialHistoryDays int
	Balances           bool // payload version 2: each account's booked balance goes with its rows
}

func defaultAdminSettings() adminSettings {
	return adminSettings{
		IdleMinutes:        defaultIdleMinutes,
		TotalMinutes:       defaultTotalMinutes,
		InitialHistoryDays: defaultInitialHistoryDays,
		Balances:           true,
	}
}

// check says what is outside the bounds, or "" when nothing is.
func (a adminSettings) check() string {
	switch {
	case a.TotalMinutes < minTotalMinutes || a.TotalMinutes > maxTotalMinutes:
		return fmt.Sprintf("A session lasts between %d and %d minutes in all.", minTotalMinutes, maxTotalMinutes)
	case a.IdleMinutes < minIdleMinutes || a.IdleMinutes > a.TotalMinutes:
		return fmt.Sprintf("The idle time is between %d minutes and the session's whole length.", minIdleMinutes)
	case a.InitialHistoryDays < minInitialHistoryDays || a.InitialHistoryDays > maxInitialHistoryDays:
		return fmt.Sprintf("First fetch history is between %d and %d days.", minInitialHistoryDays, maxInitialHistoryDays)
	}
	return ""
}

func (a adminSettings) limits() (idle, total time.Duration) {
	return time.Duration(a.IdleMinutes) * time.Minute, time.Duration(a.TotalMinutes) * time.Minute
}

// readAdminSettings reads the stored values; one never stored keeps its default. Balances absent is
// off, as the bank code reads it; setup stores them on.
func readAdminSettings(ctx context.Context, db *sql.DB) (adminSettings, error) {
	a := defaultAdminSettings()
	rows, err := db.QueryContext(ctx, `SELECT key, value FROM settings WHERE key IN (?, ?, ?, ?)`,
		idleMinutesKey, totalMinutesKey, state.FetchHistoryKey, state.IncludeBalancesKey)
	if err != nil {
		return a, err
	}
	defer func() { _ = rows.Close() }()
	a.Balances = false
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return a, err
		}
		switch k {
		case idleMinutesKey, totalMinutesKey, state.FetchHistoryKey:
			n, err := strconv.Atoi(v)
			if err != nil {
				return a, fmt.Errorf("adminweb: setting %s is not a number", k)
			}
			switch k {
			case idleMinutesKey:
				a.IdleMinutes = n
			case totalMinutesKey:
				a.TotalMinutes = n
			case state.FetchHistoryKey:
				a.InitialHistoryDays = n
			}
		case state.IncludeBalancesKey:
			a.Balances = v == "1"
		}
	}
	if err := rows.Err(); err != nil {
		return a, err
	}
	if a.check() != "" {
		// A stored value out of today's bounds gives way to the defaults rather than lock anyone out.
		d := defaultAdminSettings()
		a.IdleMinutes, a.TotalMinutes, a.InitialHistoryDays = d.IdleMinutes, d.TotalMinutes, d.InitialHistoryDays
	}
	return a, nil
}

func writeAdminSettings(ctx context.Context, db *sql.DB, a adminSettings, now time.Time) error {
	if msg := a.check(); msg != "" {
		return errors.New("adminweb: settings out of bounds")
	}
	balances := "0"
	if a.Balances {
		balances = "1"
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for k, v := range map[string]string{
		idleMinutesKey:           strconv.Itoa(a.IdleMinutes),
		totalMinutesKey:          strconv.Itoa(a.TotalMinutes),
		state.FetchHistoryKey:    strconv.Itoa(a.InitialHistoryDays),
		state.IncludeBalancesKey: balances,
	} {
		if _, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
			k, v, now.Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// applySessionSettings gives a new session the lengths the owner stored. When the vault can't be
// read, the session keeps the defaults and the log says why.
func (s *Server) applySessionSettings(sess *Session) adminSettings {
	a := defaultAdminSettings()
	err := s.withVault(sess.Work.Context(), sess, func(ctx context.Context, v *vault.Session) error {
		var err error
		a, err = readAdminSettings(ctx, v.DB().DB)
		return err
	})
	if err != nil {
		s.logf("sign-in: the session keeps the default lengths: %v", err)
		a = defaultAdminSettings()
	}
	idle, total := a.limits()
	sess.Work.SetLimits(idle, total)
	return a
}

type settingsData struct {
	adminSettings
	MinIdle, MinTotal, MaxTotal int
	MinHistory, MaxHistory      int
}

func settingsPageData(a adminSettings) settingsData {
	return settingsData{
		adminSettings: a,
		MinIdle:       minIdleMinutes,
		MinTotal:      minTotalMinutes,
		MaxTotal:      maxTotalMinutes,
		MinHistory:    minInitialHistoryDays,
		MaxHistory:    maxInitialHistoryDays,
	}
}

func (s *Server) settingsGet(w http.ResponseWriter, r *http.Request) {
	p := page(r, "settings", "Settings", nil)
	a := defaultAdminSettings()
	err := s.withVault(r.Context(), SessionFrom(r.Context()), func(ctx context.Context, v *vault.Session) error {
		var err error
		a, err = readAdminSettings(ctx, v.DB().DB)
		return err
	})
	if err != nil {
		p.Error = s.vaultTrouble(r, err)
	}
	p.Page = settingsPageData(a)
	s.renderPage(w, http.StatusOK, "page-settings", p)
}

func (s *Server) settingsPost(w http.ResponseWriter, r *http.Request) {
	p := page(r, "settings", "Settings", nil)
	a := adminSettings{Balances: r.PostFormValue("balances") == "on"}
	var errIdle, errTotal, errHistory error
	a.IdleMinutes, errIdle = strconv.Atoi(strings.TrimSpace(r.PostFormValue("idle_minutes")))
	a.TotalMinutes, errTotal = strconv.Atoi(strings.TrimSpace(r.PostFormValue("total_minutes")))
	a.InitialHistoryDays, errHistory = strconv.Atoi(strings.TrimSpace(r.PostFormValue("initial_history_days")))
	if errIdle != nil || errTotal != nil || errHistory != nil {
		p.Error = "Type the minutes and days as whole numbers."
		p.Page = settingsPageData(a)
		s.renderPage(w, http.StatusBadRequest, "page-settings", p)
		return
	}
	if msg := a.check(); msg != "" {
		p.Error = msg
		p.Page = settingsPageData(a)
		s.renderPage(w, http.StatusBadRequest, "page-settings", p)
		return
	}
	err := s.withVault(r.Context(), SessionFrom(r.Context()), func(ctx context.Context, v *vault.Session) error {
		return writeAdminSettings(ctx, v.DB().DB, a, s.now())
	})
	if err != nil {
		p.Error = s.vaultTrouble(r, err)
		if errors.Is(err, errSessionEnded) {
			s.renderPage(w, http.StatusUnauthorized, "page-settings", p)
			return
		}
	} else {
		p.Notice = "Saved. The new session lengths apply from your next sign-in."
	}
	p.Page = settingsPageData(a)
	s.renderPage(w, http.StatusOK, "page-settings", p)
}
