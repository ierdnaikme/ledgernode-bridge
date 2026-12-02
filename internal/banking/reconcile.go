package banking

// Reconciliation maps the accounts Enable Banking returned onto the connector's immutable
// source_account_key values. A match must be unambiguous; anything else is left for admin review
// and never silently claims an existing key.

// ExistingAccount is a retained account row: its immutable source key, the provider UID it last
// carried, and every identification hash stored for it.
type ExistingAccount struct {
	Key     [16]byte
	UID     string
	Aliases map[string]struct{}
}

// Reconciliation holds, by index into the incoming accounts, which ones matched a retained key,
// which are new, and which are ambiguous; Review is the set of retained keys to flag. Absent lists
// the retained keys that ended up neither matched nor in Review, in retained order: the renewed
// authorization does not carry them, so their stored provider UID is now stale.
type Reconciliation struct {
	Matched   map[int][16]byte
	Inserted  []int
	Ambiguous []int
	Review    map[[16]byte]struct{}
	Absent    [][16]byte
}

func newReconciliation() Reconciliation {
	return Reconciliation{
		Matched: make(map[int][16]byte),
		Review:  make(map[[16]byte]struct{}),
	}
}

// ReconcileAccounts maps the incoming accounts onto retained source keys.
func ReconcileAccounts(incoming []Account, existing []ExistingAccount) Reconciliation {
	result := newReconciliation()
	candidates := make(map[int][][16]byte, len(incoming))
	for index, account := range incoming {
		candidates[index] = matchCandidates(account, existing)
	}
	claims := make(map[[16]byte][]int)
	for index := range incoming {
		switch len(candidates[index]) {
		case 0:
		case 1:
			claims[candidates[index][0]] = append(claims[candidates[index][0]], index)
		default:
			result.Ambiguous = append(result.Ambiguous, index)
			for _, key := range candidates[index] {
				result.Review[key] = struct{}{}
			}
		}
	}
	for key, indexes := range claims {
		if len(indexes) == 1 {
			result.Matched[indexes[0]] = key
			continue
		}
		result.Review[key] = struct{}{}
		result.Ambiguous = append(result.Ambiguous, indexes...)
	}
	result.resolveInserts(incoming, existing, candidates)
	result.resolveAbsent(existing)

	return result
}

// resolveAbsent collects the retained accounts the renewal did not carry. Provider account UIDs are
// scoped to one authorization, so a retained account that was neither matched nor flagged would
// keep a UID the provider is about to retire; the caller marks it no longer shared instead.
func (r *Reconciliation) resolveAbsent(existing []ExistingAccount) {
	matched := make(map[[16]byte]struct{}, len(r.Matched))
	for _, key := range r.Matched {
		matched[key] = struct{}{}
	}
	for _, account := range existing {
		if _, ok := matched[account.Key]; ok {
			continue
		}
		if _, flagged := r.Review[account.Key]; flagged {
			continue
		}
		r.Absent = append(r.Absent, account.Key)
	}
}

// resolveInserts assigns new source keys to unmatched accounts, unless the provider reused the
// account UID of a retained row — a recycled identifier is an ambiguity, not a new account.
func (r *Reconciliation) resolveInserts(
	incoming []Account,
	existing []ExistingAccount,
	candidates map[int][][16]byte,
) {
	retained := make(map[string][16]byte, len(existing))
	claimed := make(map[[16]byte]struct{}, len(r.Matched))
	for _, key := range r.Matched {
		claimed[key] = struct{}{}
	}
	for _, account := range existing {
		if _, taken := claimed[account.Key]; taken {
			continue
		}
		retained[account.UID] = account.Key
	}
	ambiguous := make(map[int]struct{}, len(r.Ambiguous))
	for _, index := range r.Ambiguous {
		ambiguous[index] = struct{}{}
	}
	for index, account := range incoming {
		if _, alreadyMatched := r.Matched[index]; alreadyMatched {
			continue
		}
		if _, alreadyAmbiguous := ambiguous[index]; alreadyAmbiguous {
			continue
		}
		if len(candidates[index]) != 0 {
			continue
		}
		if key, collision := retained[account.UID]; collision {
			r.Review[key] = struct{}{}
			r.Ambiguous = append(r.Ambiguous, index)
			continue
		}
		r.Inserted = append(r.Inserted, index)
	}
}

// matchCandidates returns every retained account sharing an identification-hash alias with the
// incoming account. Accounts that carry no aliases at all fall back to an exact account-UID match,
// and only against retained accounts that carry no hashes either.
func matchCandidates(account Account, existing []ExistingAccount) [][16]byte {
	aliases := account.Aliases
	var candidates [][16]byte
	for _, stored := range existing {
		if len(aliases) == 0 {
			if len(stored.Aliases) == 0 && stored.UID == account.UID {
				candidates = append(candidates, stored.Key)
			}
			continue
		}
		for _, alias := range aliases {
			if _, shared := stored.Aliases[alias]; shared {
				candidates = append(candidates, stored.Key)
				break
			}
		}
	}

	return candidates
}
