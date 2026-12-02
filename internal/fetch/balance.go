package fetch

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
)

// balanceSource is the optional balance capability of a provider source. Both real providers have
// it; a source without it simply yields no balances.
type balanceSource interface {
	Balances(ctx context.Context, accountID, accountCurrency string) (*banking.Balance, error)
}

// balanceRun is the state shared by the accounts of one fetch run. Balances are read only when the
// administrator turned them on, and a rate limit or usage limit stops further balance reads for the
// rest of the run (GoCardless limits each account's daily calls per endpoint).
type balanceRun struct {
	enabled bool
	stopped bool
}

func (s *Service) balancesEnabled(ctx context.Context) bool {
	value, err := state.GetSetting(ctx, s.database, state.IncludeBalancesKey)

	return err == nil && value == "1"
}

// fetchBalance reads and stores one account's latest booked balance after its transactions were
// committed. It reports whether a balance was skipped. Every failure is skip-only: it is counted
// and logged as a coarse class, and it never touches connection, consent, cooldown, attempt, or
// fetch-run state and never fails the fetch.
func (s *Service) fetchBalance(ctx context.Context, target accountTarget, run *balanceRun, now time.Time) bool {
	if run == nil || !run.enabled || run.stopped {
		return false
	}
	var source balanceSource
	switch target.provider {
	case providerEnableBanking:
		source, _ = s.source.(balanceSource)
	case providerGoCardless:
		if s.gocardless != nil {
			source, _ = s.gocardless.(balanceSource)
		}
	}
	if source == nil {
		return false
	}
	if s.guard(ctx, s.beforeContact) != nil {
		run.stopped = true
		return true
	}
	balance, err := source.Balances(ctx, target.uid, target.currency)
	if err == nil && balance != nil {
		err = s.storeBalance(ctx, target, *balance, now)
	}
	if err == nil {
		return false
	}
	if errors.Is(err, banking.ErrRateLimited) || errors.Is(err, banking.ErrUsageLimit) {
		run.stopped = true
	}
	s.logger.Printf("event=account_reading_skipped class=%s", banking.FailureClass(err))

	return true
}

// storeBalance upserts the account's single balance row. The change revision starts at 1 and
// advances only when the amount, side, currency, or reference date changed; an identical balance
// only refreshes fetched_at. A balance that fails the table's constraints is refused by the
// database, so an unexportable balance can never be stored.
func (s *Service) storeBalance(ctx context.Context, target accountTarget, balance banking.Balance, now time.Time) error {
	if !balance.Valid(target.currency) {
		return banking.ErrUnusableBalance
	}
	transaction, err := s.database.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = transaction.Rollback() }()
	var amount, side, currency, date string
	var revision int64
	err = transaction.QueryRowContext(ctx, `
		SELECT amount_text, credit_debit, currency, reference_date, change_revision
		FROM account_balances WHERE source_account_key = ?
	`, target.key[:]).Scan(&amount, &side, &currency, &date, &revision)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err = transaction.ExecContext(ctx, `
			INSERT INTO account_balances(
				source_account_key, amount_text, credit_debit, currency, reference_date,
				balance_type, fetched_at, change_revision
			) VALUES (?, ?, ?, ?, ?, 'booked', ?, 1)
		`, target.key[:], balance.Amount, balance.CreditDebit, balance.Currency, balance.ReferenceDate, now.Unix())
	case err != nil:
		return err
	case amount == balance.Amount && side == balance.CreditDebit && currency == balance.Currency &&
		date == balance.ReferenceDate:
		_, err = transaction.ExecContext(ctx, `
			UPDATE account_balances SET fetched_at = MAX(fetched_at, ?) WHERE source_account_key = ?
		`, now.Unix(), target.key[:])
	default:
		_, err = transaction.ExecContext(ctx, `
			UPDATE account_balances
			SET amount_text = ?, credit_debit = ?, currency = ?, reference_date = ?,
			    fetched_at = ?, change_revision = ?
			WHERE source_account_key = ?
		`, balance.Amount, balance.CreditDebit, balance.Currency, balance.ReferenceDate,
			now.Unix(), revision+1, target.key[:])
	}
	if err != nil {
		return err
	}

	return transaction.Commit()
}
