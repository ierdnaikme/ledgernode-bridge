package eb

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

const bankCatalog = `{"aspsps":[{"name":"Test Bank","country":"FI","maximum_consent_validity":7776000}]}`

type authorizedFlow struct {
	service  *Service
	database *sql.DB
	mock     *mockEnableBanking
}

func newAuthorizedFlow(t testing.TB) authorizedFlow {
	t.Helper()
	mock := newMockEnableBanking(t)
	service, database, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)
	mock.respond("/aspsps", bankCatalog)
	mock.respond("/auth", `{"url":"https://bank.example/sca?token=abc"}`)

	return authorizedFlow{service: service, database: database, mock: mock}
}

// connections is the provider-neutral read model over the flow's database and fixed clock.
func (f authorizedFlow) connections() *banking.Lifecycle {
	return f.service.lifecycle
}

// start returns the state Enable Banking would echo back on the callback, read from the request
// the connector actually sent.
func (f authorizedFlow) start(t testing.TB, connectionID string) (AuthorizationStart, string) {
	t.Helper()
	start, err := f.service.StartAuthorization(context.Background(), "Test Bank", "FI", connectionID)
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		Access struct {
			ValidUntil string `json:"valid_until"`
		} `json:"access"`
		ASPSP struct {
			Name    string `json:"name"`
			Country string `json:"country"`
		} `json:"aspsp"`
		State       string `json:"state"`
		RedirectURL string `json:"redirect_url"`
		PSUType     string `json:"psu_type"`
	}
	for index := len(f.mock.requests) - 1; index >= 0; index-- {
		if f.mock.requests[index].Path == "/auth" {
			if err := json.Unmarshal([]byte(f.mock.requests[index].Body), &body); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if body.State == "" {
		t.Fatal("no authorization request was sent")
	}

	return start, body.State
}

func (f authorizedFlow) session(t testing.TB, sessionID string, accounts []map[string]any, validUntil string) {
	t.Helper()
	payload := map[string]any{
		"session_id": sessionID,
		"accounts":   accounts,
		"access":     map[string]any{"valid_until": validUntil},
	}
	f.mock.respond("/sessions", mustJSON(t, payload))
}

func account(uid, name, currency, hash, iban string, aliases ...string) map[string]any {
	value := map[string]any{
		"uid":                 uid,
		"name":                name,
		"currency":            currency,
		"identification_hash": hash,
		"account_id":          map[string]any{"iban": iban},
	}
	if len(aliases) > 0 {
		value["identification_hashes"] = aliases
	}

	return value
}

func TestStartAuthorizationBuildsTheDocumentedRequest(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)
	start, stateValue := flow.start(t, "")

	if start.URL != "https://bank.example/sca?token=abc" || start.Renewal {
		t.Fatalf("start = %+v", start)
	}
	var body map[string]any
	for _, recorded := range flow.mock.requests {
		if recorded.Path == "/auth" {
			if err := json.Unmarshal([]byte(recorded.Body), &body); err != nil {
				t.Fatal(err)
			}
		}
	}
	access, _ := body["access"].(map[string]any)
	aspsp, _ := body["aspsp"].(map[string]any)
	if body["redirect_url"] != "https://connector.example.ts.net/eb/callback" {
		t.Fatalf("redirect URL = %v", body["redirect_url"])
	}
	if body["psu_type"] != "personal" || aspsp["name"] != "Test Bank" || aspsp["country"] != "FI" {
		t.Fatalf("authorization body = %v", body)
	}
	// 7 776 000 seconds is the bank's own maximum consent validity from the catalog.
	wantValidUntil := testNow.Add(7776000 * time.Second).Format(time.RFC3339)
	if access["valid_until"] != wantValidUntil {
		t.Fatalf("valid_until = %v, want %v", access["valid_until"], wantValidUntil)
	}
	if _, requestedTransactions := access["transactions"]; requestedTransactions {
		t.Fatal("authorization sent an undocumented transactions access field")
	}
	if _, requestedBalances := access["balances"]; requestedBalances {
		t.Fatal("authorization requested balances even though the connector does not use them")
	}
	if len(stateValue) != 43 {
		t.Fatalf("state length = %d", len(stateValue))
	}

	// Only the hash of the state is retained.
	var stored []byte
	if err := flow.database.QueryRowContext(
		context.Background(), "SELECT state_sha256 FROM auth_sessions",
	).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	digest := tokenDigest([]byte(stateValue))
	if len(stored) != 32 {
		t.Fatalf("stored state length = %d", len(stored))
	}
	if string(stored) == stateValue {
		t.Fatal("the raw authorization state was stored")
	}
	expected := tokenDigest(mustDecodeState(t, stateValue))
	if string(stored) != string(expected[:]) || string(stored) == string(digest[:]) {
		t.Fatal("stored state is not the hash of the issued state")
	}
}

func TestStartAuthorizationRejectsUnknownBankAndMissingSetup(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)
	if _, err := flow.service.StartAuthorization(
		context.Background(), "Other Bank", "FI", "",
	); !errors.Is(err, ErrUnknownBank) {
		t.Fatalf("unknown bank error = %v", err)
	}
	if _, err := flow.service.StartAuthorization(
		context.Background(), "Test Bank", "FI", "3f0a1e5c-0000-4000-8000-000000000000",
	); !errors.Is(err, ErrConnectionNotFound) {
		t.Fatalf("unknown connection error = %v", err)
	}

	mock := newMockEnableBanking(t)
	service, database, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)
	if _, err := database.ExecContext(
		context.Background(), "UPDATE settings SET value = '' WHERE key = ?", "connector_base_url",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := service.StartAuthorization(
		context.Background(), "Test Bank", "FI", "",
	); !errors.Is(err, ErrBaseURLRequired) {
		t.Fatalf("missing base URL error = %v", err)
	}
}

func TestCallbackStateMatrix(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)
	_, stateValue := flow.start(t, "")
	flow.session(t, "session-1", []map[string]any{
		account("uid-1", "Everyday", "EUR", "hash-1", "FI2112345600000785"),
	}, "2026-11-04T15:00:00Z")

	// None of these spends a state. They also report banking.ErrStateNotClaimable, which is what tells
	// the callback page the journey's bank round trip is still open (review F-08).
	for name, testCase := range map[string]struct{ state, code string }{
		"missing state":   {"", "code-1"},
		"malformed state": {"not-base64url!!", "code-1"},
		"unknown state":   {strings.Repeat("A", 43), "code-1"},
	} {
		_, err := flow.service.CompleteAuthorization(context.Background(), testCase.state, testCase.code)
		if !errors.Is(err, ErrInvalidAuthorization) || !errors.Is(err, banking.ErrStateNotClaimable) {
			t.Fatalf("%s error = %v", name, err)
		}
	}

	result, err := flow.service.CompleteAuthorization(context.Background(), stateValue, "code-1")
	if err != nil {
		t.Fatal(err)
	}
	if result.Accounts != 1 || result.Added != 1 || result.NeedsReview != 0 {
		t.Fatalf("result = %+v", result)
	}
	if result.ValidUntil == nil || result.ValidUntil.Format(time.RFC3339) != "2026-11-04T15:00:00Z" {
		t.Fatalf("consent expiry = %+v", result.ValidUntil)
	}
	// Replay of a consumed state must never create a second connection.
	if _, err := flow.service.CompleteAuthorization(
		context.Background(), stateValue, "code-1",
	); !errors.Is(err, ErrInvalidAuthorization) {
		t.Fatalf("replayed state error = %v", err)
	}
	connections, err := flow.connections().Connections(context.Background())
	if err != nil || len(connections) != 1 {
		t.Fatalf("connections = %+v, %v", connections, err)
	}
	if connections[0].Accounts != 1 || connections[0].NeedsReview != 0 {
		t.Fatalf("connection = %+v", connections[0])
	}
	if flow.connections().ConsentExpired(connections[0]) {
		t.Fatal("a future consent must not read as expired")
	}

	// A bank that cancels redirects with the journey's state and no code. That state is spent: the
	// round trip is over, and the same state cannot be completed afterwards.
	_, cancelled := flow.start(t, "")
	_, err = flow.service.CompleteAuthorization(context.Background(), cancelled, "")
	if !errors.Is(err, ErrInvalidAuthorization) || errors.Is(err, banking.ErrStateNotClaimable) {
		t.Fatalf("cancelled redirect error = %v", err)
	}
	if _, err := flow.service.CompleteAuthorization(
		context.Background(), cancelled, "code-1",
	); !errors.Is(err, banking.ErrStateNotClaimable) {
		t.Fatalf("completing a cancelled state = %v", err)
	}
	if connections, err := flow.connections().Connections(context.Background()); err != nil || len(connections) != 1 {
		t.Fatalf("connections after a cancelled redirect = %+v, %v", connections, err)
	}
}

func TestAuthorizationWithoutAccountsIsRejected(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)
	_, stateValue := flow.start(t, "")
	flow.session(t, "session-empty", nil, "2026-11-04T15:00:00Z")

	_, err := flow.service.CompleteAuthorization(context.Background(), stateValue, "code-empty")
	if !errors.Is(err, ErrNoAccounts) {
		t.Fatalf("empty authorization error = %v", err)
	}
	if FailureClass(err) != "no_accounts" || !IsProviderFailure(err) {
		t.Fatalf("empty authorization class = %q, provider = %v", FailureClass(err), IsProviderFailure(err))
	}
	connections, listErr := flow.connections().Connections(context.Background())
	if listErr != nil || len(connections) != 0 {
		t.Fatalf("empty authorization persisted connections = %+v, %v", connections, listErr)
	}
}

func TestEmptyRenewalPreservesWorkingConnection(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)
	_, stateValue := flow.start(t, "")
	flow.session(t, "session-working", []map[string]any{
		account("uid-1", "Everyday", "EUR", "hash-1", "FI2112345600000785"),
	}, "2026-11-04T15:00:00Z")
	first, err := flow.service.CompleteAuthorization(context.Background(), stateValue, "code-1")
	if err != nil {
		t.Fatal(err)
	}

	_, renewalState := flow.start(t, first.ConnectionID)
	flow.session(t, "session-empty", nil, "2027-02-02T15:00:00Z")
	if _, err := flow.service.CompleteAuthorization(
		context.Background(), renewalState, "code-empty",
	); !errors.Is(err, ErrNoAccounts) {
		t.Fatalf("empty renewal error = %v", err)
	}

	var sessionID string
	var accounts int
	if err := flow.database.QueryRowContext(context.Background(), `
		SELECT c.eb_session_id, COUNT(a.source_account_key)
		FROM bank_connections c
		LEFT JOIN bank_accounts a ON a.connection_id = c.id
		GROUP BY c.id
	`).Scan(&sessionID, &accounts); err != nil {
		t.Fatal(err)
	}
	if sessionID != "session-working" || accounts != 1 {
		t.Fatalf("working connection changed to session %q with %d account(s)", sessionID, accounts)
	}
}

func TestAccountMetadataIsNFCAndUsesCharacterLimitsBeforePersistence(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)
	_, stateValue := flow.start(t, "")
	decomposed := strings.Repeat("e\u0301", maxDisplayText)
	flow.session(t, "session-unicode", []map[string]any{
		account("uid-unicode", decomposed, "EUR", "hash-unicode", "FI2112345600000785"),
	}, "2026-11-04T15:00:00Z")

	if _, err := flow.service.CompleteAuthorization(context.Background(), stateValue, "code-unicode"); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := flow.database.QueryRowContext(context.Background(),
		"SELECT name FROM bank_accounts WHERE eb_account_uid = ?", "uid-unicode",
	).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	want := strings.Repeat("é", maxDisplayText)
	if stored != want {
		t.Fatalf("stored account name was not normalized to NFC")
	}
}

func TestExpiredAuthorizationStateIsRejected(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)
	_, stateValue := flow.start(t, "")
	if _, err := flow.database.ExecContext(
		context.Background(),
		"UPDATE auth_sessions SET created_at = ?, expires_at = ?",
		testNow.Add(-time.Hour).Unix(), testNow.Add(-30*time.Minute).Unix(),
	); err != nil {
		t.Fatal(err)
	}
	if _, err := flow.service.CompleteAuthorization(
		context.Background(), stateValue, "code-1",
	); !errors.Is(err, ErrInvalidAuthorization) {
		t.Fatalf("expired state error = %v", err)
	}
	if len(flow.mock.requests) == 0 {
		t.Fatal("expected recorded requests")
	}
	for _, recorded := range flow.mock.requests {
		if recorded.Path == "/sessions" {
			t.Fatal("an expired state must not exchange the code")
		}
	}
}

func TestFailedAuthorizationRequestBurnsItsState(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)
	flow.mock.fail("/auth", http.StatusBadGateway, `{"error":"ASPSP_TIMEOUT"}`)
	if _, err := flow.service.StartAuthorization(
		context.Background(), "Test Bank", "FI", "",
	); !errors.Is(err, ErrBankUnavailable) {
		t.Fatalf("provider failure error = %v", err)
	}
	var pending int
	if err := flow.database.QueryRowContext(
		context.Background(), "SELECT COUNT(*) FROM auth_sessions WHERE status = 'pending'",
	).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 0 {
		t.Fatalf("pending states after a failed start = %d", pending)
	}
}

func TestRenewalPreservesSourceAccountKeys(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)
	_, stateValue := flow.start(t, "")
	flow.session(t, "session-1", []map[string]any{
		account("uid-1", "Everyday", "EUR", "hash-1", "FI2112345600000785"),
		account("uid-2", "Savings", "EUR", "hash-2", "FI2112345600000786"),
	}, "2026-11-04T15:00:00Z")
	first, err := flow.service.CompleteAuthorization(context.Background(), stateValue, "code-1")
	if err != nil {
		t.Fatal(err)
	}
	before := accountKeys(t, flow.database)

	// The provider rotates both account UIDs and reports the previous hash as an alias.
	_, renewalState := flow.start(t, first.ConnectionID)
	flow.session(t, "session-2", []map[string]any{
		account("uid-9", "Everyday", "EUR", "hash-1b", "FI2112345600000785", "hash-1"),
		account("uid-8", "Savings", "EUR", "hash-2", "FI2112345600000786"),
	}, "2027-02-02T15:00:00Z")
	renewal, err := flow.service.CompleteAuthorization(context.Background(), renewalState, "code-2")
	if err != nil {
		t.Fatal(err)
	}
	if renewal.ConnectionID != first.ConnectionID {
		t.Fatalf("renewal created a new connection %q", renewal.ConnectionID)
	}
	if renewal.Matched != 2 || renewal.Added != 0 || renewal.NeedsReview != 0 {
		t.Fatalf("renewal result = %+v", renewal)
	}
	after := accountKeys(t, flow.database)
	if len(after) != 2 {
		t.Fatalf("accounts after renewal = %v", after)
	}
	for key, uid := range after {
		if _, known := before[key]; !known {
			t.Fatalf("source key %q was not preserved across renewal", key)
		}
		if uid != "uid-9" && uid != "uid-8" {
			t.Fatalf("account %q kept the stale provider UID %q", key, uid)
		}
	}
	// The retained alias set keeps both the old and the new hash.
	var aliases int
	if err := flow.database.QueryRowContext(
		context.Background(), "SELECT COUNT(*) FROM bank_account_identifications",
	).Scan(&aliases); err != nil {
		t.Fatal(err)
	}
	if aliases != 3 {
		t.Fatalf("retained aliases = %d, want 3", aliases)
	}
	connections, err := flow.connections().Connections(context.Background())
	if err != nil || len(connections) != 1 {
		t.Fatalf("connections = %+v, %v", connections, err)
	}
	if connections[0].ValidUntil == nil ||
		connections[0].ValidUntil.Format(time.RFC3339) != "2027-02-02T15:00:00Z" {
		t.Fatalf("renewed consent expiry = %+v", connections[0].ValidUntil)
	}
}

func TestAmbiguousRenewalNeedsReviewInsteadOfClaimingAKey(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)
	_, stateValue := flow.start(t, "")
	flow.session(t, "session-1", []map[string]any{
		account("uid-1", "Everyday", "EUR", "hash-1", "FI2112345600000785"),
	}, "2026-11-04T15:00:00Z")
	first, err := flow.service.CompleteAuthorization(context.Background(), stateValue, "code-1")
	if err != nil {
		t.Fatal(err)
	}
	before := accountKeys(t, flow.database)

	// Two incoming accounts both claim the retained alias: neither may take the existing key.
	_, renewalState := flow.start(t, first.ConnectionID)
	flow.session(t, "session-2", []map[string]any{
		account("uid-1", "Everyday", "EUR", "hash-1", "FI2112345600000785"),
		account("uid-2", "Everyday copy", "EUR", "hash-1", "FI2112345600000785"),
	}, "2026-11-04T15:00:00Z")
	renewal, err := flow.service.CompleteAuthorization(context.Background(), renewalState, "code-2")
	if err != nil {
		t.Fatal(err)
	}
	if renewal.Matched != 0 || renewal.Added != 0 || renewal.NeedsReview != 2 {
		t.Fatalf("ambiguous renewal result = %+v", renewal)
	}
	after := accountKeys(t, flow.database)
	if len(after) != len(before) {
		t.Fatalf("ambiguous renewal changed the account set: %v -> %v", before, after)
	}
	connections, err := flow.connections().Connections(context.Background())
	if err != nil || len(connections) != 1 || connections[0].NeedsReview != 1 {
		t.Fatalf("connections = %+v, %v", connections, err)
	}
}

func TestNewAccountOnRenewalGetsItsOwnKey(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)
	_, stateValue := flow.start(t, "")
	flow.session(t, "session-1", []map[string]any{
		account("uid-1", "Everyday", "EUR", "hash-1", "FI2112345600000785"),
	}, "2026-11-04T15:00:00Z")
	first, err := flow.service.CompleteAuthorization(context.Background(), stateValue, "code-1")
	if err != nil {
		t.Fatal(err)
	}
	_, renewalState := flow.start(t, first.ConnectionID)
	flow.session(t, "session-2", []map[string]any{
		account("uid-1", "Everyday", "EUR", "hash-1", "FI2112345600000785"),
		account("uid-3", "New account", "EUR", "hash-3", "FI2112345600000787"),
	}, "2026-11-04T15:00:00Z")
	renewal, err := flow.service.CompleteAuthorization(context.Background(), renewalState, "code-2")
	if err != nil {
		t.Fatal(err)
	}
	if renewal.Matched != 1 || renewal.Added != 1 || renewal.NeedsReview != 0 {
		t.Fatalf("renewal result = %+v", renewal)
	}
}

func TestStoredAccountsCarryMaskedIdentifiersOnly(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)
	_, stateValue := flow.start(t, "")
	flow.session(t, "session-1", []map[string]any{
		account("uid-1", "Everyday", "EUR", "hash-1", "FI2112345600000785"),
	}, "2026-11-04T15:00:00Z")
	if _, err := flow.service.CompleteAuthorization(context.Background(), stateValue, "code-1"); err != nil {
		t.Fatal(err)
	}
	var masked string
	if err := flow.database.QueryRowContext(
		context.Background(), "SELECT iban_masked FROM bank_accounts",
	).Scan(&masked); err != nil {
		t.Fatal(err)
	}
	if masked != "FI •••• 0785" {
		t.Fatalf("masked IBAN = %q", masked)
	}
}

func TestDuplicateProviderAccountUIDsAreRejected(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)
	_, stateValue := flow.start(t, "")
	flow.session(t, "session-1", []map[string]any{
		account("uid-1", "Everyday", "EUR", "hash-1", "FI2112345600000785"),
		account("uid-1", "Duplicate", "EUR", "hash-2", "FI2112345600000786"),
	}, "2026-11-04T15:00:00Z")
	if _, err := flow.service.CompleteAuthorization(
		context.Background(), stateValue, "code-1",
	); !errors.Is(err, ErrMalformedResponse) {
		t.Fatalf("duplicate UID error = %v", err)
	}
}

func mustDecodeState(t testing.TB, value string) []byte {
	t.Helper()
	decoded, err := decodeToken(value, stateBytes)
	if err != nil {
		t.Fatal(err)
	}

	return decoded
}

func accountKeys(t testing.TB, database *sql.DB) map[string]string {
	t.Helper()
	rows, err := database.QueryContext(
		context.Background(), "SELECT source_account_key, eb_account_uid FROM bank_accounts",
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	accounts := make(map[string]string)
	for rows.Next() {
		var key []byte
		var uid string
		if err := rows.Scan(&key, &uid); err != nil {
			t.Fatal(err)
		}
		var identifier [16]byte
		copy(identifier[:], key)
		accounts[formatUUID(identifier)] = uid
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	return accounts
}

// "The request failed", "the callback failed", and "it expired unused" are three different
// operational stories that all used to read as a bare 'failed'.
func TestAuthorizationFailureStageIsRecorded(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)

	// 1. The authorization request itself is rejected: nothing ever reached a bank.
	flow.mock.fail("/auth", http.StatusBadGateway, `{"error":"ASPSP_TIMEOUT"}`)
	if _, err := flow.service.StartAuthorization(
		context.Background(), "Test Bank", "FI", "",
	); !errors.Is(err, ErrBankUnavailable) {
		t.Fatalf("provider failure error = %v", err)
	}
	assertStage(t, flow, "request", 1)

	// 2. A state that is never used and simply expires.
	flow.mock.statuses["/auth"] = http.StatusOK
	flow.mock.respond("/auth", `{"url":"https://bank.example/sca?token=abc"}`)
	flow.start(t, "")
	if _, err := flow.database.ExecContext(context.Background(),
		"UPDATE auth_sessions SET created_at = ?, expires_at = ? WHERE status = 'pending'",
		testNow.Add(-time.Hour).Unix(), testNow.Add(-30*time.Minute).Unix(),
	); err != nil {
		t.Fatal(err)
	}
	flow.start(t, "") // starting another authorization runs the expiry housekeeping
	assertStage(t, flow, "expired", 1)

	// 3. A real callback arrives and the code exchange fails.
	_, stateValue := flow.start(t, "")
	flow.mock.fail("/sessions", http.StatusBadRequest, `{"error":"WRONG_CREDENTIALS_PROVIDED"}`)
	if _, err := flow.service.CompleteAuthorization(
		context.Background(), stateValue, "code-1",
	); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("exchange failure error = %v", err)
	}
	assertStage(t, flow, "callback", 1)
}

func assertStage(t testing.TB, flow authorizedFlow, stage string, want int) {
	t.Helper()
	var count int
	if err := flow.database.QueryRowContext(context.Background(),
		"SELECT COUNT(*) FROM auth_sessions WHERE failure_stage = ?", stage,
	).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != want {
		t.Fatalf("sessions at stage %q = %d, want %d", stage, count, want)
	}
}
