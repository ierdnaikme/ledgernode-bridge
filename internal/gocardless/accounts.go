package gocardless

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

const (
	// accountConcurrency bounds how many accounts are prepared at once.
	accountConcurrency = 4
	// defaultPollInterval spaces the readiness reads of one account.
	defaultPollInterval = time.Second
	// unknownCurrency is ISO 4217's "no currency", used when the bank reports no usable one.
	unknownCurrency = "XXX"
	statusReady     = "READY"
	aliasDomain     = "LN-GC-ACCOUNT-v1"
	aliasSeparator  = "\x1f"
)

// AccountMetadata reads one account's metadata. The response must describe the account that was
// asked for.
func (c *Client) AccountMetadata(ctx context.Context, accountID string) (AccountMetadata, error) {
	segment, err := banking.EscapePathSegment(accountID)
	if err != nil {
		return AccountMetadata{}, err
	}
	var metadata AccountMetadata
	if err := c.call(ctx, endpointAccountMetadata, http.MethodGet, "/api/v2/accounts/"+segment+"/", nil, nil, &metadata); err != nil {
		return AccountMetadata{}, err
	}
	if err := metadata.validate(); err != nil {
		return AccountMetadata{}, err
	}
	if metadata.ID != accountID {
		return AccountMetadata{}, banking.ErrMalformedResponse
	}

	return metadata, nil
}

// AccountDetails reads one account's details.
func (c *Client) AccountDetails(ctx context.Context, accountID string) (AccountDetails, error) {
	segment, err := banking.EscapePathSegment(accountID)
	if err != nil {
		return AccountDetails{}, err
	}
	var details AccountDetails
	if err := c.call(ctx, endpointAccountDetails, http.MethodGet, "/api/v2/accounts/"+segment+"/details/", nil, nil, &details); err != nil {
		return AccountDetails{}, err
	}
	if err := details.validate(); err != nil {
		return AccountDetails{}, err
	}

	return details, nil
}

// accountsFor prepares every account of a linked requisition, at most four at a time. The first
// failure cancels the rest and is the one returned. Running out of the completion deadline is the
// bank being unavailable, not a defect.
//
// Readiness polling stops completionReserve before the completion deadline; the details read runs
// under the full remaining budget. Shortening only the polling keeps the reserve for what follows
// it (the details read and persistence) without starving the details read of an account that turns
// READY just before the polling deadline, which a shortened deadline on the whole preparation would.
func (s *Service) accountsFor(ctx context.Context, claimed banking.ClaimedState, requisition Requisition) ([]banking.Account, error) {
	group, cancel := context.WithCancel(ctx)
	defer cancel()
	polling := group
	if deadline, bounded := ctx.Deadline(); bounded {
		var stopPolling context.CancelFunc
		polling, stopPolling = context.WithDeadline(group, deadline.Add(-completionReserve))
		defer stopPolling()
	}
	accounts := make([]banking.Account, len(requisition.Accounts))
	semaphore := make(chan struct{}, accountConcurrency)
	var (
		wait    sync.WaitGroup
		mu      sync.Mutex
		failure error
	)
	for index, accountID := range requisition.Accounts {
		wait.Add(1)
		go func() {
			defer wait.Done()
			select {
			case semaphore <- struct{}{}:
				defer func() { <-semaphore }()
			case <-group.Done():
				return
			}
			account, err := s.readyAccount(group, polling, claimed.InstitutionID, accountID)
			if err != nil && ctx.Err() != nil {
				err = ErrBankUnavailable
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if failure == nil {
					failure = err
					cancel()
				}
				return
			}
			accounts[index] = account
		}()
	}
	wait.Wait()
	if failure != nil {
		return nil, failure
	}
	if ctx.Err() != nil {
		return nil, ErrBankUnavailable
	}

	return accounts, nil
}

// readyAccount waits for one account to become READY under the polling context, then reads its
// details once under ctx. Running out of the polling deadline is the bank being unavailable.
func (s *Service) readyAccount(ctx, polling context.Context, institutionID, accountID string) (banking.Account, error) {
	metadata, err := s.waitReady(polling, institutionID, accountID)
	if err != nil {
		if polling.Err() != nil {
			return banking.Account{}, ErrBankUnavailable
		}
		return banking.Account{}, err
	}
	details, err := s.client.AccountDetails(ctx, accountID)
	if err != nil {
		return banking.Account{}, err
	}

	return buildAccount(accountID, metadata, details), nil
}

// waitReady polls the account metadata until the account is READY. A dead account fails as an
// expired consent; any other status keeps waiting until the deadline.
func (s *Service) waitReady(ctx context.Context, institutionID, accountID string) (AccountMetadata, error) {
	for {
		metadata, err := s.client.AccountMetadata(ctx, accountID)
		if err != nil {
			return AccountMetadata{}, err
		}
		if metadata.InstitutionID != "" && metadata.InstitutionID != institutionID {
			return AccountMetadata{}, ErrMalformedResponse
		}
		switch metadata.Status {
		case statusReady:
			return metadata, nil
		case "ERROR", "SUSPENDED", "EXPIRED":
			return AccountMetadata{}, ErrConsentExpired
		}
		timer := time.NewTimer(s.pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return AccountMetadata{}, ErrBankUnavailable
		case <-timer.C:
		}
	}
}

// buildAccount maps one account's metadata and details onto the neutral account. The owner's name
// is never read.
func buildAccount(accountID string, metadata AccountMetadata, details AccountDetails) banking.Account {
	account := details.Account
	currency := unknownCurrency
	if validCurrency(account.Currency) {
		currency = account.Currency
	}
	masked := ""
	switch {
	case strings.TrimSpace(account.IBAN) != "":
		masked = banking.MaskIdentifier(account.IBAN)
	case strings.TrimSpace(account.BBAN) != "":
		masked = banking.MaskIdentifier(account.BBAN)
	default:
		masked = strings.TrimSpace(account.MaskedPAN)
	}
	masked = norm.NFC.String(masked)
	name := ""
	for _, candidate := range []string{account.Name, account.DisplayName, account.Product} {
		if trimmed := strings.TrimSpace(candidate); trimmed != "" {
			name = norm.NFC.String(trimmed)
			break
		}
	}
	nameCurrency := currency
	if currency == unknownCurrency {
		nameCurrency = ""
	}
	aliases := accountAliases(metadata, details)
	primary := ""
	if len(aliases) > 0 {
		primary = aliases[0]
	}

	return banking.Account{
		UID:              accountID,
		Name:             banking.DisplayName(name, masked, nameCurrency),
		Currency:         currency,
		MaskedIdentifier: masked,
		PrimaryAlias:     primary,
		Aliases:          aliases,
	}
}

// validCurrency accepts exactly three upper-case ASCII letters.
func validCurrency(value string) bool {
	if len(value) != 3 {
		return false
	}
	for index := 0; index < len(value); index++ {
		if value[index] < 'A' || value[index] > 'Z' {
			return false
		}
	}

	return true
}

// accountAliases computes the connector-owned aliases, deduplicated, with the IBAN alias first so
// the primary alias is the IBAN one when any exists.
func accountAliases(metadata AccountMetadata, details AccountDetails) []string {
	account := details.Account
	compact := func(value string) string {
		return strings.ReplaceAll(strings.TrimSpace(value), " ", "")
	}
	upper := func(value string) string {
		return strings.ToUpper(compact(value))
	}
	candidates := []struct{ kind, value string }{
		{"iban", upper(account.IBAN)},
		{"iban", upper(metadata.IBAN)},
		{"bban", upper(account.BBAN)},
		{"bban", upper(metadata.BBAN)},
		{"scan", compact(account.SCAN)},
		{"msisdn", compact(account.MSISDN)},
		{"masked_pan", strings.TrimSpace(account.MaskedPAN)},
		{"resource_id", strings.TrimSpace(account.ResourceID)},
	}
	seen := make(map[string]struct{}, len(candidates))
	aliases := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate.value == "" {
			continue
		}
		alias := aliasHash(candidate.kind, candidate.value)
		if _, duplicate := seen[alias]; duplicate {
			continue
		}
		seen[alias] = struct{}{}
		aliases = append(aliases, alias)
	}

	return aliases
}

func aliasHash(kind, value string) string {
	sum := sha256.Sum256([]byte(aliasDomain + aliasSeparator + kind + aliasSeparator + value))

	return hex.EncodeToString(sum[:])
}
