package fetch

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
	"github.com/ierdnaikme/ledgernode-bridge/internal/securitylog"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
)

const (
	// MinimumInterval is the PSD2 unattended-access convention: at most four fetches a day.
	MinimumInterval = state.MinimumFetchInterval
	// MaximumAttemptsPerDay is the same limit enforced against recorded attempts, so a restart
	// loop or repeated manual refreshes cannot exceed it either.
	MaximumAttemptsPerDay = 4

	// attemptBookkeepingTimeout bounds recording an attempt's outcome after its fetch context ended.
	attemptBookkeepingTimeout = 5 * time.Second
	// ManualFetchBudget bounds one administrator-triggered fetch; it is the same ceiling one
	// connection gets in a phone job.
	ManualFetchBudget = 3 * time.Minute

	defaultInterval           = 24 * time.Hour
	maximumInterval           = state.MaximumFetchInterval
	defaultJitter             = 30 * time.Minute
	defaultInitialHistoryDays = 90
	maximumInitialHistoryDays = state.MaximumFetchHistory
	// overlapDays is how far before an account's watermark a later fetch starts. A pending card
	// hold that the bank books a week later under its original date, or a back-dated correction,
	// arrives only if its date is inside the next window (review F-21). Identity dedup makes the
	// overlap free apart from response size; 30 days covers ordinary holds. It never reaches
	// further back than the configured initial history.
	overlapDays = 30

	// IntervalSettingKey and HistorySettingKey are exported for the single transaction that updates
	// connector identity and its schedule together.
	IntervalSettingKey = state.FetchIntervalKey
	HistorySettingKey  = state.FetchHistoryKey
)

var (
	// ErrConnectionNotFound is returned for an unknown or removed connection.
	ErrConnectionNotFound = errors.New("bank connection was not found")
	// ErrConnectionDisconnected is returned before recording an attempt for an inactive connection.
	ErrConnectionDisconnected = errors.New("bank connection is disconnected")
	// ErrNoAccounts is returned before recording an attempt when authorization yielded no accounts.
	ErrNoAccounts = errors.New("bank connection has no authorized accounts")
	// ErrRateLimited is returned when a fetch would exceed the unattended-access cap.
	ErrRateLimited = errors.New("this connection already reached its daily fetch limit")
	// ErrFetchInProgress is returned when a manual fetch finds another fetch already running.
	ErrFetchInProgress = errors.New("a fetch is already running")
	// ErrInvalidSchedule is returned for an out-of-range schedule setting.
	ErrInvalidSchedule = state.ErrInvalidFetchSchedule
)

// TransactionSource is the Enable Banking boundary this package depends on.
type TransactionSource interface {
	Transactions(ctx context.Context, accountUID, dateFrom, dateTo string) ([]eb.Transaction, error)
}

type Config struct {
	// GoCardless is the GoCardless transaction source; nil until the provider is wired, in which
	// case a GoCardless connection fails its attempt as not configured.
	GoCardless GoCardlessSource
	Now        func() time.Time
	Random     io.Reader
	// Logger receives coarse balance-skip classes only; nil discards.
	Logger securitylog.Logger
	// Jitter spreads scheduled fetches so they do not all land on the same minute.
	Jitter time.Duration
	// BeforeContact runs before every bank contact and BeforeCommit before every commit of fetched
	// rows. An error from either stops the fetch: no contact or commit follows (see ErrStopped).
	// BeforeCommit runs inside the fetch's transaction, which holds the database's one connection,
	// so it must not use the database.
	BeforeContact func(context.Context) error
	BeforeCommit  func(context.Context) error
}

// Service runs bank fetches and owns the fetch watermark, schedule, and attempt history.
type Service struct {
	database      *sql.DB
	source        TransactionSource
	gocardless    GoCardlessSource
	now           func() time.Time
	random        io.Reader
	jitter        time.Duration
	logger        securitylog.Logger
	beforeContact func(context.Context) error
	beforeCommit  func(context.Context) error
	// stopped is set when a guard stopped the fetch; PhoneFetch reads it. Guarded by running.
	stopped bool
	// running serializes fetches: the state database has a single writer and a bank connection
	// must never be fetched twice concurrently.
	running sync.Mutex
}

func NewService(database *sql.DB, source TransactionSource, config Config) *Service {
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.Random == nil {
		config.Random = rand.Reader
	}
	if config.Jitter < 0 {
		config.Jitter = 0
	}
	if config.Jitter == 0 {
		config.Jitter = defaultJitter
	}

	return &Service{
		database:   database,
		source:     source,
		gocardless: config.GoCardless,
		now:        config.Now,
		random:     config.Random,
		jitter:     config.Jitter,
		logger:     securitylog.OrDiscard(config.Logger),

		beforeContact: config.BeforeContact,
		beforeCommit:  config.BeforeCommit,
	}
}

// Schedule is the connector-wide fetch configuration. The interval is retained audit data that
// schedules nothing: fetches run only when the phone syncs or the administrator asks.
type Schedule struct {
	Interval           time.Duration
	InitialHistoryDays int
}

func (s *Service) Schedule(ctx context.Context) (Schedule, error) {
	interval, err := s.readSetting(ctx, IntervalSettingKey, int64(defaultInterval.Seconds()))
	if err != nil {
		return Schedule{}, err
	}
	history, err := s.readSetting(ctx, HistorySettingKey, defaultInitialHistoryDays)
	if err != nil {
		return Schedule{}, err
	}
	schedule := Schedule{
		Interval:           time.Duration(interval) * time.Second,
		InitialHistoryDays: int(history),
	}
	if schedule.Interval < MinimumInterval || schedule.Interval > maximumInterval {
		schedule.Interval = defaultInterval
	}
	if schedule.InitialHistoryDays < 1 || schedule.InitialHistoryDays > maximumInitialHistoryDays {
		schedule.InitialHistoryDays = defaultInitialHistoryDays
	}

	return schedule, nil
}

// UpdateSchedule stores a new schedule. The interval floor is the unattended-access cap; an
// operator cannot configure the connector to poll a bank more often than four times a day.
func (s *Service) UpdateSchedule(ctx context.Context, interval time.Duration, initialHistoryDays int) error {
	if err := ValidateSchedule(interval, initialHistoryDays); err != nil {
		return err
	}
	now := s.now().UTC()
	transaction, err := s.database.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin fetch schedule update: %w", err)
	}
	defer func() { _ = transaction.Rollback() }()
	if err := StoreSchedule(ctx, transaction, interval, initialHistoryDays, now); err != nil {
		return err
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit fetch schedule update: %w", err)
	}
	return nil
}

// ValidateSchedule enforces the unattended-access interval and bounded initial history contract.
func ValidateSchedule(interval time.Duration, initialHistoryDays int) error {
	if err := state.ValidateFetchSchedule(interval, initialHistoryDays); err != nil {
		return ErrInvalidSchedule
	}
	return nil
}

// StoreSchedule writes both schedule values through the caller's transaction.
func StoreSchedule(
	ctx context.Context,
	transaction *sql.Tx,
	interval time.Duration,
	initialHistoryDays int,
	now time.Time,
) error {
	if err := state.StoreFetchSchedule(ctx, transaction, interval, initialHistoryDays, now); err != nil {
		return err
	}
	return nil
}

func (s *Service) readSetting(ctx context.Context, key string, fallback int64) (int64, error) {
	value, err := state.GetSetting(ctx, s.database, key)
	if err != nil {
		return 0, fmt.Errorf("read fetch setting: %w", err)
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return fallback, nil
	}

	return parsed, nil
}

// jitteredNext returns the next scheduled time for one connection, spread by up to ±jitter so
// several connections never contact their banks in lockstep.
func (s *Service) jitteredNext(now time.Time, interval time.Duration) (time.Time, error) {
	if s.jitter <= 0 {
		return now.Add(interval), nil
	}
	span := int64(2*s.jitter) / int64(time.Second)
	if span <= 0 {
		return now.Add(interval), nil
	}
	offset, err := randomInt63n(s.random, span)
	if err != nil {
		return time.Time{}, err
	}
	next := now.Add(interval).Add(time.Duration(offset)*time.Second - s.jitter)
	if earliest := now.Add(MinimumInterval); next.Before(earliest) {
		next = earliest
	}

	return next, nil
}

func randomInt63n(reader io.Reader, bound int64) (int64, error) {
	if bound <= 0 {
		return 0, nil
	}
	var raw [8]byte
	if _, err := io.ReadFull(reader, raw[:]); err != nil {
		return 0, fmt.Errorf("generate fetch jitter: %w", err)
	}
	var value int64
	for _, item := range raw {
		value = value<<8 | int64(item)
	}
	if value < 0 {
		value = -(value + 1)
	}

	return value % bound, nil
}
