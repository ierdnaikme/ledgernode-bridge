package fetch

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gocardless"
)

const (
	providerEnableBanking = "enable_banking"
	providerGoCardless    = "gocardless"
)

// GoCardlessSource is the GoCardless boundary this package depends on.
type GoCardlessSource interface {
	Transactions(ctx context.Context, accountID, dateFrom, dateTo string) (gocardless.Transactions, error)
}

// retrieved is one account's provider rows after normalization, with the rows v1 does not import
// counted rather than dropped quietly.
type retrieved struct {
	contents []envelope.TransactionContent
	// matchDates runs parallel to contents: the provider's structured purchase date for the row,
	// or "" when the provider supplied none or not a real calendar date. It lives beside the
	// content, never inside it, so no digest changes; it is stored but never exported.
	matchDates []string
	// from and to are the inclusive bounds the rows were actually requested and enforced over (for
	// GoCardless, after clamping to the granted history), which is the window disappearance uses.
	from, to       string
	unusable       int
	pendingSkipped int
	outOfWindow    int
	superseded     int
	// earlierVersions holds, per entry reference, the versions this response proved to be earlier
	// versions of the row it kept under that reference.
	earlierVersions map[string][]bankVersion
}

// retrieve fetches one account's rows for the inclusive window from the account's provider and
// normalizes them into export content.
func (s *Service) retrieve(ctx context.Context, target accountTarget, from, to string) (retrieved, error) {
	switch target.provider {
	case providerEnableBanking:
		return s.retrieveEnableBanking(ctx, target, from, to)
	case providerGoCardless:
		return s.retrieveGoCardless(ctx, target, from, to)
	default:
		return retrieved{}, fmt.Errorf("unsupported bank provider %q", target.provider)
	}
}

func (s *Service) retrieveEnableBanking(
	ctx context.Context,
	target accountTarget,
	from, to string,
) (retrieved, error) {
	transactions, err := s.source.Transactions(ctx, target.uid, from, to)
	if err != nil {
		return retrieved{}, err
	}
	transactions, superseded, earlier := collapseVersions(transactions, enableBankingVersion)
	result := retrieved{
		contents:        make([]envelope.TransactionContent, 0, len(transactions)),
		matchDates:      make([]string, 0, len(transactions)),
		superseded:      superseded,
		earlierVersions: earlier,
		from:            from,
		to:              to,
	}
	for _, transaction := range transactions {
		content, err := normalize(target.keyText, target.bankName, transaction)
		switch {
		case errors.Is(err, errNotBooked):
			result.pendingSkipped++
		case err != nil:
			result.unusable++
		case content.BookingDate < from || content.BookingDate > to:
			// The provider request carries these exact inclusive bounds, but an ASPSP can still
			// return older or future rows. Enforce the same window over the normalized effective
			// booking date before identity resolution or any durable transaction write.
			result.outOfWindow++
		default:
			result.contents = append(result.contents, content)
			result.matchDates = append(result.matchDates, enableBankingMatchDate(transaction))
		}
	}

	return result, nil
}

func (s *Service) retrieveGoCardless(
	ctx context.Context,
	target accountTarget,
	from, to string,
) (retrieved, error) {
	if s.gocardless == nil {
		return retrieved{}, banking.ErrNotConfigured
	}
	from = clampToGrantedHistory(from, to, target.maxHistoricalDays)
	response, err := s.gocardless.Transactions(ctx, target.uid, from, to)
	if err != nil {
		return retrieved{}, err
	}
	booked, superseded, earlier := collapseVersions(response.Booked(), goCardlessVersion)
	result := retrieved{
		contents:        make([]envelope.TransactionContent, 0, len(booked)),
		matchDates:      make([]string, 0, len(booked)),
		from:            from,
		to:              to,
		pendingSkipped:  response.PendingCount(),
		superseded:      superseded,
		earlierVersions: earlier,
	}
	for _, transaction := range booked {
		content, err := normalizeGoCardless(target.keyText, target.bankName, transaction)
		switch {
		case err != nil:
			result.unusable++
		case content.BookingDate < from || content.BookingDate > to:
			// Same inclusive-window enforcement as Enable Banking, over the clamped bounds.
			result.outOfWindow++
		default:
			// GoCardless supplies no purchase date, so its rows can never be linked.
			result.contents = append(result.contents, content)
			result.matchDates = append(result.matchDates, "")
		}
	}

	return result, nil
}

// clampToGrantedHistory keeps date_from within the history the agreement granted: the earliest
// allowed day is today - (days - 1), the inclusive-window guard. A missing grant leaves it alone.
func clampToGrantedHistory(from, to string, maxHistoricalDays *int) string {
	if maxHistoricalDays == nil || *maxHistoricalDays < 1 {
		return from
	}
	today, err := time.Parse(dateLayout, to)
	if err != nil {
		return from
	}
	earliest := today.AddDate(0, 0, -(*maxHistoricalDays - 1)).Format(dateLayout)
	if from < earliest {
		return earliest
	}

	return from
}
