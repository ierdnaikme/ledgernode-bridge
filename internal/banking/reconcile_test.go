package banking

import "testing"

func retained(key byte, uid string, aliases ...string) ExistingAccount {
	stored := ExistingAccount{UID: uid, Aliases: make(map[string]struct{}, len(aliases))}
	stored.Key[15] = key
	for _, alias := range aliases {
		stored.Aliases[alias] = struct{}{}
	}

	return stored
}

func incoming(uid, hash string, aliases ...string) Account {
	account := Account{UID: uid, PrimaryAlias: hash}
	for _, alias := range append([]string{hash}, aliases...) {
		if alias != "" {
			account.Aliases = append(account.Aliases, alias)
		}
	}

	return account
}

func TestReconcileMatchesOnRetainedAliases(t *testing.T) {
	t.Parallel()
	existing := []ExistingAccount{retained(1, "old-uid", "hash-a")}
	outcome := ReconcileAccounts([]Account{incoming("new-uid", "hash-b", "hash-a")}, existing)

	if len(outcome.Matched) != 1 || outcome.Matched[0] != existing[0].Key {
		t.Fatalf("matched = %v", outcome.Matched)
	}
	if len(outcome.Inserted) != 0 || len(outcome.Ambiguous) != 0 || len(outcome.Review) != 0 {
		t.Fatalf("outcome = %+v", outcome)
	}
}

func TestReconcileInsertsUnknownAccounts(t *testing.T) {
	t.Parallel()
	outcome := ReconcileAccounts(
		[]Account{incoming("uid-1", "hash-1"), incoming("uid-2", "hash-2")},
		[]ExistingAccount{retained(1, "uid-3", "hash-3")},
	)
	if len(outcome.Inserted) != 2 || len(outcome.Matched) != 0 {
		t.Fatalf("outcome = %+v", outcome)
	}
}

func TestReconcileTreatsMultipleCandidatesAsAmbiguous(t *testing.T) {
	t.Parallel()
	existing := []ExistingAccount{
		retained(1, "uid-1", "hash-a"),
		retained(2, "uid-2", "hash-b"),
	}
	outcome := ReconcileAccounts([]Account{incoming("uid-9", "hash-a", "hash-b")}, existing)

	if len(outcome.Matched) != 0 || len(outcome.Inserted) != 0 || len(outcome.Ambiguous) != 1 {
		t.Fatalf("outcome = %+v", outcome)
	}
	if len(outcome.Review) != 2 {
		t.Fatalf("review set = %v", outcome.Review)
	}
}

func TestReconcileRejectsTwoAccountsClaimingOneKey(t *testing.T) {
	t.Parallel()
	existing := []ExistingAccount{retained(1, "uid-1", "hash-a")}
	outcome := ReconcileAccounts(
		[]Account{incoming("uid-1", "hash-a"), incoming("uid-2", "hash-a")},
		existing,
	)
	if len(outcome.Matched) != 0 || len(outcome.Ambiguous) != 2 || len(outcome.Review) != 1 {
		t.Fatalf("outcome = %+v", outcome)
	}
}

func TestReconcileFlagsRecycledAccountUID(t *testing.T) {
	t.Parallel()
	// A retained account keeps its UID while a different account arrives carrying the same UID.
	existing := []ExistingAccount{retained(1, "uid-1", "hash-a")}
	outcome := ReconcileAccounts([]Account{incoming("uid-1", "hash-z")}, existing)

	if len(outcome.Inserted) != 0 || len(outcome.Matched) != 0 {
		t.Fatalf("outcome = %+v", outcome)
	}
	if len(outcome.Ambiguous) != 1 || len(outcome.Review) != 1 {
		t.Fatalf("outcome = %+v", outcome)
	}
}

func TestReconcileFallsBackToUIDOnlyWithoutHashes(t *testing.T) {
	t.Parallel()
	existing := []ExistingAccount{retained(1, "uid-1"), retained(2, "uid-2", "hash-b")}
	outcome := ReconcileAccounts([]Account{incoming("uid-1", "")}, existing)
	if len(outcome.Matched) != 1 || outcome.Matched[0] != existing[0].Key {
		t.Fatalf("outcome = %+v", outcome)
	}

	// A hashed retained account is never matched by a bare UID.
	hashOnly := ReconcileAccounts([]Account{incoming("uid-2", "")}, existing)
	if len(hashOnly.Matched) != 0 || len(hashOnly.Ambiguous) != 1 {
		t.Fatalf("outcome = %+v", hashOnly)
	}
}

func TestReconcileReportsRetainedAccountsTheRenewalDoesNotCarry(t *testing.T) {
	t.Parallel()
	existing := []ExistingAccount{
		retained(1, "uid-1", "hash-a"),
		retained(2, "uid-2", "hash-b"),
		retained(3, "uid-3", "hash-c"),
		retained(4, "uid-4", "hash-d"),
	}
	// hash-a matches cleanly, hash-b and hash-c are both claimed by one ambiguous account, and
	// hash-d is not carried at all.
	outcome := ReconcileAccounts([]Account{
		incoming("new-1", "hash-a"),
		incoming("new-2", "hash-b", "hash-c"),
	}, existing)
	if len(outcome.Absent) != 1 || outcome.Absent[0] != existing[3].Key {
		t.Fatalf("absent = %v", outcome.Absent)
	}
	if len(outcome.Review) != 2 {
		t.Fatalf("review = %v", outcome.Review)
	}

	if first := ReconcileAccounts([]Account{incoming("uid-1", "hash-a")}, nil); len(first.Absent) != 0 {
		t.Fatalf("a first connection has nothing to be absent: %v", first.Absent)
	}
}
