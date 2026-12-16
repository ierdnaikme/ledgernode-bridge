package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"
)

const (
	ConnectorNameKey    = "connector_name"
	ConnectorBaseURLKey = "connector_base_url"
	FetchIntervalKey    = "fetch_interval_seconds"
	FetchHistoryKey     = "fetch_initial_history_days"
	// IncludeBalancesKey turns balances on: when "1" the connector reads each account's booked
	// balance after a fetch and exports it in payload v2. Absent or anything else means off.
	IncludeBalancesKey = "include_balances_in_exports"

	MinimumFetchInterval = 6 * time.Hour
	MaximumFetchInterval = 7 * 24 * time.Hour
	MaximumFetchHistory  = 730
)

var ErrInvalidFetchSchedule = errors.New("fetch schedule is out of range")

func GetSetting(ctx context.Context, database *sql.DB, key string) (string, error) {
	var value string
	if err := database.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = ?", key).Scan(&value); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", fmt.Errorf("setting %q not found", key)
		}
		return "", fmt.Errorf("read setting: %w", err)
	}

	return value, nil
}

func ValidateFetchSchedule(interval time.Duration, initialHistoryDays int) error {
	if interval < MinimumFetchInterval || interval > MaximumFetchInterval ||
		initialHistoryDays < 1 || initialHistoryDays > MaximumFetchHistory {
		return ErrInvalidFetchSchedule
	}
	return nil
}

func StoreFetchSchedule(
	ctx context.Context,
	transaction *sql.Tx,
	interval time.Duration,
	initialHistoryDays int,
	now time.Time,
) error {
	if err := ValidateFetchSchedule(interval, initialHistoryDays); err != nil {
		return err
	}
	settings := [][2]string{
		{FetchIntervalKey, strconv.FormatInt(int64(interval.Seconds()), 10)},
		{FetchHistoryKey, strconv.Itoa(initialHistoryDays)},
	}
	for _, setting := range settings {
		if _, err := transaction.ExecContext(ctx, `
			INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
		`, setting[0], setting[1], now.Unix()); err != nil {
			return fmt.Errorf("write fetch setting: %w", err)
		}
	}
	return nil
}

func SetSetting(ctx context.Context, database *sql.DB, key, value string, now time.Time) error {
	_, err := database.ExecContext(ctx, `
		INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
	`, key, value, now.Unix())
	if err != nil {
		return fmt.Errorf("write setting: %w", err)
	}

	return nil
}
