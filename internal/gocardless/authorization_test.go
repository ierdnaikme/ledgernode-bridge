package gocardless

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state/statetest"
)

const authInstitution = `{"id":"BANK_LU","name":"Bank LU","bic":"BBBBLULL","transaction_total_days":"730","max_access_valid_for_days":"180","countries":["LU"]}`

const authSandboxInstitution = `{"id":"SANDBOXFINANCE_SFIN0000","name":"Sandbox Finance","bic":"SFIN0000","transaction_total_days":"90","countries":["XX"],"max_access_valid_for_days":"180","supported_features":[],"identification_codes":[]}`

type authMock struct {
	mu          sync.Mutex
	requests    []string
	bodies      map[string][]byte
	institution string
	instStatus  int
	agreement   string
	agreeStatus int
	requisition string
	reqStatus   int
	// readRequisition answers GET of req-1.
	readRequisition string
	readStatus      int
	// metadata answers GET of the account, one entry per call with the last repeating; details
	// answers its details.
	metadata      []string
	metadataCalls int
	metadataCode  int
	// onMetadata, when set, runs on every metadata read before it is answered.
	onMetadata    func()
	details       string
	detailsStatus int
	// holdDelete, when set, makes every DELETE wait until it is closed; stallAgreement makes the
	// agreement creation wait until the client gives up.
	holdDelete     chan struct{}
	stallAgreement bool
	// deleteStatus, when set, answers every DELETE with that status.
	deleteStatus int
}

func (m *authMock) seen() []string {
	m.mu.Lock()
	defer m.mu.Unlock()

	return append([]string(nil), m.requests...)
}

func (m *authMock) body(key string) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.bodies[key]
}

func newAuthMock() *authMock {
	return &authMock{
		bodies:          map[string][]byte{},
		institution:     authInstitution,
		instStatus:      http.StatusOK,
		agreement:       `{"id":"agr-1","institution_id":"BANK_LU","max_historical_days":730,"access_valid_for_days":180,"accepted":""}`,
		agreeStatus:     http.StatusCreated,
		requisition:     `{"id":"req-1","status":"CR","accounts":[],"link":"https://ob.example.com/start/abc","agreement":"agr-1","institution_id":"BANK_LU"}`,
		reqStatus:       http.StatusCreated,
		readRequisition: `{"id":"req-1","status":"LN","accounts":["acc-1"],"link":"https://ob.example.com/start/abc","agreement":"agr-1","institution_id":"BANK_LU"}`,
		readStatus:      http.StatusOK,
		metadata:        []string{`{"id":"acc-1","status":"READY","iban":"LU280019400644750000","institution_id":"BANK_LU"}`},
		metadataCode:    http.StatusOK,
		details:         `{"account":{"iban":"LU28 0019 4006 4475 0000","currency":"EUR","name":"Current"}}`,
		detailsStatus:   http.StatusOK,
	}
}

func (m *authMock) handler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/v2/token/new/" {
		_, _ = w.Write([]byte(goodToken))
		return
	}
	body, _ := io.ReadAll(r.Body)
	m.mu.Lock()
	key := r.Method + " " + r.URL.Path
	m.requests = append(m.requests, key)
	m.bodies[key] = body
	m.mu.Unlock()
	if r.Method == http.MethodDelete && m.holdDelete != nil {
		select {
		case <-m.holdDelete:
		case <-r.Context().Done():
		}
	}
	if m.stallAgreement && key == "POST /api/v2/agreements/enduser/" {
		<-r.Context().Done()
		return
	}
	reply := func(status int, content string) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(content))
	}
	switch key {
	case "GET /api/v2/institutions/BANK_LU/":
		reply(m.instStatus, m.institution)
	case "GET /api/v2/institutions/" + SandboxInstitutionID + "/":
		reply(http.StatusOK, authSandboxInstitution)
	case "POST /api/v2/agreements/enduser/":
		reply(m.agreeStatus, m.agreement)
	case "POST /api/v2/requisitions/":
		reply(m.reqStatus, m.requisition)
	case "GET /api/v2/requisitions/req-1/":
		reply(m.readStatus, m.readRequisition)
	case "GET /api/v2/accounts/acc-1/":
		m.mu.Lock()
		index := min(m.metadataCalls, len(m.metadata)-1)
		m.metadataCalls++
		content := m.metadata[index]
		onMetadata := m.onMetadata
		m.mu.Unlock()
		if onMetadata != nil {
			onMetadata()
		}
		reply(m.metadataCode, content)
	case "GET /api/v2/accounts/acc-1/details/":
		reply(m.detailsStatus, m.details)
	default:
		if r.Method == http.MethodDelete && m.deleteStatus != 0 {
			w.WriteHeader(m.deleteStatus)
			return
		}
		w.WriteHeader(http.StatusOK)
	}
}

type authFixture struct {
	service  *Service
	database *sql.DB
	mock     *authMock
}

var authNow = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

func newAuthFixture(t *testing.T, baseURL string) *authFixture {
	t.Helper()
	database, err := statetest.Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	mock := newAuthMock()
	server := httptest.NewServer(http.HandlerFunc(mock.handler))
	t.Cleanup(server.Close)
	service := NewService(database, Config{
		Now:        func() time.Time { return authNow },
		APIBaseURL: server.URL,
		Random:     bytes.NewReader(bytes.Repeat([]byte{7}, 4096)),
	})
	service.tokens = NewTokenManager(service.minter, fixedSecrets, nil)
	service.client = NewClient(service.tokens, ClientConfig{BaseURL: server.URL})
	// Registered after the database and server, so it runs first: a background sweep or deletion
	// must finish before either closes or the temporary directory is removed.
	t.Cleanup(service.Wait)
	if baseURL != "" {
		if err := state.SetSetting(context.Background(), database, state.ConnectorBaseURLKey, baseURL, authNow); err != nil {
			t.Fatal(err)
		}
	}

	return &authFixture{service: service, database: database, mock: mock}
}

type stateRow struct {
	status, stage, provider, institution, requisition, bank, country string
	days                                                             sql.NullInt64
	validUntil, expires                                              int64
	connection                                                       []byte
}

func (f *authFixture) states(t *testing.T) []stateRow {
	t.Helper()
	rows, err := f.database.QueryContext(context.Background(), `SELECT status, COALESCE(failure_stage,''), provider, COALESCE(institution_id,''),
		COALESCE(requisition_id,''), aspsp_name, aspsp_country, max_historical_days, requested_valid_until, expires_at, connection_id
		FROM auth_sessions ORDER BY created_at, rowid`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []stateRow
	for rows.Next() {
		var row stateRow
		if err := rows.Scan(&row.status, &row.stage, &row.provider, &row.institution, &row.requisition,
			&row.bank, &row.country, &row.days, &row.validUntil, &row.expires, &row.connection); err != nil {
			t.Fatal(err)
		}
		out = append(out, row)
	}

	return out
}

func TestStartAuthorizationHappyPath(t *testing.T) {
	f := newAuthFixture(t, "https://connector.example.com")
	start, err := f.service.StartAuthorization(context.Background(), "BANK_LU", "LU", "")
	if err != nil {
		t.Fatal(err)
	}
	if start.URL != "https://ob.example.com/start/abc" || start.BankName != "Bank LU" || start.Country != "LU" ||
		start.Renewal || !start.ExpiresAt.Equal(authNow.Add(20*time.Minute)) {
		t.Fatalf("start = %+v", start)
	}
	var agreement map[string]any
	if err := json.Unmarshal(f.mock.body("POST /api/v2/agreements/enduser/"), &agreement); err != nil {
		t.Fatal(err)
	}
	if agreement["institution_id"] != "BANK_LU" || agreement["max_historical_days"] != float64(730) ||
		agreement["access_valid_for_days"] != float64(180) {
		t.Fatalf("agreement = %v", agreement)
	}
	scope, _ := json.Marshal(agreement["access_scope"])
	if string(scope) != `["balances","details","transactions"]` {
		t.Fatalf("scope = %s", scope)
	}
	var requisition map[string]any
	if err := json.Unmarshal(f.mock.body("POST /api/v2/requisitions/"), &requisition); err != nil {
		t.Fatal(err)
	}
	// Seven-byte randomness encodes to a fixed state, so the redirect is exact.
	wantRedirect := "https://connector.example.com/gc/callback/" + encodeToken(bytes.Repeat([]byte{7}, 32))
	if requisition["redirect"] != wantRedirect || requisition["agreement"] != "agr-1" || len(requisition) != 3 {
		t.Fatalf("requisition = %v", requisition)
	}
	if len(requisition["redirect"].(string)) != len("https://connector.example.com/gc/callback/")+43 {
		t.Fatalf("state is not 43 characters: %v", requisition["redirect"])
	}
	rows := f.states(t)
	if len(rows) != 1 {
		t.Fatalf("states = %+v", rows)
	}
	row := rows[0]
	if row.status != "pending" || row.provider != "gocardless" || row.institution != "BANK_LU" ||
		row.requisition != "req-1" || row.bank != "Bank LU" || row.country != "LU" ||
		row.days.Int64 != 730 || row.expires != authNow.Add(20*time.Minute).Unix() ||
		row.validUntil != authNow.AddDate(0, 0, 180).Unix() || row.connection != nil {
		t.Fatalf("row = %+v", row)
	}
}

func TestStartAuthorizationDefaultsAndClampsDays(t *testing.T) {
	cases := map[string][2]float64{
		`{"id":"BANK_LU","name":"B","countries":["LU"]}`:                                                                   {90, 90},
		`{"id":"BANK_LU","name":"B","transaction_total_days":"0","max_access_valid_for_days":"0","countries":["LU"]}`:      {1, 1},
		`{"id":"BANK_LU","name":"B","transaction_total_days":"5000","max_access_valid_for_days":"900","countries":["LU"]}`: {730, 730},
	}
	for institution, want := range cases {
		f := newAuthFixture(t, "https://connector.example.com")
		f.mock.institution = institution
		if _, err := f.service.StartAuthorization(context.Background(), "BANK_LU", "LU", ""); err != nil {
			t.Fatal(err)
		}
		var agreement map[string]any
		_ = json.Unmarshal(f.mock.body("POST /api/v2/agreements/enduser/"), &agreement)
		if agreement["max_historical_days"] != want[0] || agreement["access_valid_for_days"] != want[1] {
			t.Fatalf("%s: agreement = %v", institution, agreement)
		}
	}
}

func TestStartAuthorizationRefusesBeforeAnyProviderWrite(t *testing.T) {
	cases := []struct {
		name, base, id, country string
		want                    error
	}{
		{"no base URL", "", "BANK_LU", "LU", ErrBaseURLRequired},
		{"empty institution", "https://c.example.com", "", "LU", ErrUnknownBank},
		{"bad country", "https://c.example.com", "BANK_LU", "lu", ErrUnknownBank},
		{"country not offered", "https://c.example.com", "BANK_LU", "FR", ErrUnknownBank},
	}
	for _, tc := range cases {
		f := newAuthFixture(t, tc.base)
		if _, err := f.service.StartAuthorization(context.Background(), tc.id, tc.country, ""); !errors.Is(err, tc.want) {
			t.Fatalf("%s: err = %v", tc.name, err)
		}
		for _, request := range f.mock.seen() {
			if strings.HasPrefix(request, "POST") {
				t.Fatalf("%s: provider write %q", tc.name, request)
			}
		}
		if rows := f.states(t); len(rows) != 0 {
			t.Fatalf("%s: states = %+v", tc.name, rows)
		}
	}
}

func TestStartAuthorizationUnknownInstitutionIs404(t *testing.T) {
	f := newAuthFixture(t, "https://connector.example.com")
	f.mock.instStatus = http.StatusNotFound
	if _, err := f.service.StartAuthorization(context.Background(), "BANK_LU", "LU", ""); !errors.Is(err, ErrUnknownBank) {
		t.Fatalf("err = %v", err)
	}
}

func TestStartAuthorizationRecordsWhatTheAgreementGranted(t *testing.T) {
	f := newAuthFixture(t, "https://connector.example.com")
	// The institution allows 730 and 180 days; the agreement grants less.
	f.mock.agreement = `{"id":"agr-1","institution_id":"BANK_LU","max_historical_days":90,"access_valid_for_days":90,"accepted":""}`
	if _, err := f.service.StartAuthorization(context.Background(), "BANK_LU", "LU", ""); err != nil {
		t.Fatal(err)
	}
	var requested map[string]any
	if err := json.Unmarshal(f.mock.body("POST /api/v2/agreements/enduser/"), &requested); err != nil {
		t.Fatal(err)
	}
	if requested["max_historical_days"] != float64(730) || requested["access_valid_for_days"] != float64(180) {
		t.Fatalf("requested = %v", requested)
	}
	rows := f.states(t)
	if len(rows) != 1 || rows[0].days.Int64 != 90 || rows[0].validUntil != authNow.AddDate(0, 0, 90).Unix() {
		t.Fatalf("states = %+v", rows)
	}

	if _, err := f.service.CompleteAuthorization(context.Background(), callbackState); err != nil {
		t.Fatal(err)
	}
	var days, validUntil int64
	if err := f.database.QueryRowContext(context.Background(), "SELECT max_historical_days, valid_until FROM bank_connections").
		Scan(&days, &validUntil); err != nil {
		t.Fatal(err)
	}
	if days != 90 || validUntil != authNow.AddDate(0, 0, 90).Unix() {
		t.Fatalf("connection = %d days, valid until %d", days, validUntil)
	}
}

func TestStartAuthorizationHasAnOverallDeadline(t *testing.T) {
	f := newAuthFixture(t, "https://connector.example.com")
	f.service.startTimeout = 100 * time.Millisecond
	f.mock.stallAgreement = true

	if _, err := f.service.StartAuthorization(context.Background(), "BANK_LU", "LU", ""); !errors.Is(err, ErrNetwork) {
		t.Fatalf("err = %v", err)
	}
	// The expired budget must not stop the state from being burned.
	rows := f.states(t)
	if len(rows) != 1 || rows[0].status != "failed" || rows[0].stage != "request" {
		t.Fatalf("states = %+v", rows)
	}
}

func TestStartAuthorizationFailuresBurnTheStateAtRequest(t *testing.T) {
	cases := []struct {
		name   string
		adjust func(*authMock)
		want   error
		delete string
	}{
		{"agreement rejected", func(m *authMock) { m.agreeStatus = 400 }, ErrBankRejectedAccess, ""},
		{"agreement for another bank", func(m *authMock) {
			m.agreement = `{"id":"agr-1","institution_id":"OTHER","max_historical_days":90,"access_valid_for_days":90,"accepted":""}`
		}, ErrMalformedResponse, "DELETE /api/v2/agreements/enduser/agr-1/"},
		{"requisition rejected", func(m *authMock) { m.reqStatus = 400 }, ErrBankRejectedAccess, "DELETE /api/v2/agreements/enduser/agr-1/"},
		{"http link", func(m *authMock) {
			m.requisition = `{"id":"req-1","status":"CR","accounts":[],"link":"http://ob.example.com/x","agreement":"agr-1","institution_id":"BANK_LU"}`
		}, ErrMalformedResponse, "DELETE /api/v2/requisitions/req-1/"},
		{"hostless link", func(m *authMock) {
			m.requisition = `{"id":"req-1","status":"CR","accounts":[],"link":"https:///x","agreement":"agr-1","institution_id":"BANK_LU"}`
		}, ErrMalformedResponse, "DELETE /api/v2/requisitions/req-1/"},
		{"no link", func(m *authMock) {
			m.requisition = `{"id":"req-1","status":"CR","accounts":[],"agreement":"agr-1","institution_id":"BANK_LU"}`
		}, ErrMalformedResponse, "DELETE /api/v2/requisitions/req-1/"},
	}
	for _, tc := range cases {
		f := newAuthFixture(t, "https://connector.example.com")
		tc.adjust(f.mock)
		if _, err := f.service.StartAuthorization(context.Background(), "BANK_LU", "LU", ""); !errors.Is(err, tc.want) {
			t.Fatalf("%s: err = %v", tc.name, err)
		}
		rows := f.states(t)
		if len(rows) != 1 || rows[0].status != "failed" || rows[0].stage != "request" || rows[0].requisition != "" {
			t.Fatalf("%s: states = %+v", tc.name, rows)
		}
		f.service.Wait()
		seen := f.mock.seen()
		deleted := ""
		for _, request := range seen {
			if strings.HasPrefix(request, "DELETE") {
				deleted = request
			}
		}
		if deleted != tc.delete {
			t.Fatalf("%s: deleted %q, want %q (seen %v)", tc.name, deleted, tc.delete, seen)
		}
	}
}

func TestStartAuthorizationRenewalMustMatchInstitution(t *testing.T) {
	f := newAuthFixture(t, "https://connector.example.com")
	ctx := context.Background()
	insert := func(provider, institution string, id byte) string {
		identifier := [16]byte{id}
		var institutionValue any
		if institution != "" {
			institutionValue = institution
		}
		if _, err := f.database.ExecContext(ctx, `INSERT INTO bank_connections(
			id, provider, eb_session_id, aspsp_name, aspsp_country, institution_id, created_at, updated_at)
			VALUES (?, ?, 'session', 'Bank LU', 'LU', ?, 1, 1)`, identifier[:], provider, institutionValue); err != nil {
			t.Fatal(err)
		}

		return envelope.FormatUUID(identifier)
	}
	same := insert("gocardless", "BANK_LU", 1)
	other := insert("gocardless", "OTHER", 2)
	foreign := insert("enable_banking", "", 3)
	for name, id := range map[string]string{"other institution": other, "other provider": foreign, "garbage": "not-a-uuid", "missing": envelope.FormatUUID([16]byte{9})} {
		if _, err := f.service.StartAuthorization(ctx, "BANK_LU", "LU", id); !errors.Is(err, ErrConnectionNotFound) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	if len(f.states(t)) != 0 {
		t.Fatal("a refused renewal stored a state")
	}
	start, err := f.service.StartAuthorization(ctx, "BANK_LU", "LU", same)
	if err != nil || !start.Renewal {
		t.Fatalf("start = %+v, %v", start, err)
	}
	rows := f.states(t)
	if len(rows) != 1 || len(rows[0].connection) != 16 || rows[0].connection[0] != 1 {
		t.Fatalf("states = %+v", rows)
	}
}

func TestStartAuthorizationRefusesTheSandboxBankByDefault(t *testing.T) {
	ctx := context.Background()
	f := newAuthFixture(t, "https://connector.example.com")
	identifier := [16]byte{4}
	if _, err := f.database.ExecContext(ctx, `INSERT INTO bank_connections(
		id, provider, eb_session_id, aspsp_name, aspsp_country, institution_id, created_at, updated_at)
		VALUES (?, 'gocardless', 'session', 'Sandbox Finance', ?, ?, 1, 1)`,
		identifier[:], SandboxCountry, SandboxInstitutionID); err != nil {
		t.Fatal(err)
	}
	// A fresh start and a renewal of a stored sandbox connection are both refused.
	for _, connection := range []string{"", envelope.FormatUUID(identifier)} {
		if _, err := f.service.StartAuthorization(ctx, SandboxInstitutionID, SandboxCountry, connection); !errors.Is(err, ErrUnknownBank) {
			t.Fatalf("connection %q: err = %v", connection, err)
		}
	}
	if len(f.mock.seen()) != 0 || len(f.states(t)) != 0 {
		t.Fatalf("a refused start reached the provider or stored a state: %v", f.mock.seen())
	}
}

func TestStartAuthorizationAcceptsTheSandboxBankAndRenewsIt(t *testing.T) {
	ctx := context.Background()
	fixture := func() *authFixture {
		f := newAuthFixture(t, "https://connector.example.com")
		f.service.allowSandbox = true
		f.mock.agreement = strings.ReplaceAll(f.mock.agreement, "BANK_LU", SandboxInstitutionID)
		f.mock.requisition = strings.ReplaceAll(f.mock.requisition, "BANK_LU", SandboxInstitutionID)

		return f
	}
	f := fixture()
	start, err := f.service.StartAuthorization(ctx, SandboxInstitutionID, SandboxCountry, "")
	if err != nil || start.Renewal || start.Country != SandboxCountry {
		t.Fatalf("start = %+v, %v", start, err)
	}
	if _, err := fixture().service.StartAuthorization(ctx, SandboxInstitutionID, "LU", ""); !errors.Is(err, ErrUnknownBank) {
		t.Fatalf("sandbox bank in a real country: err = %v", err)
	}

	f = fixture()
	identifier := [16]byte{4}
	if _, err := f.database.ExecContext(ctx, `INSERT INTO bank_connections(
		id, provider, eb_session_id, aspsp_name, aspsp_country, institution_id, created_at, updated_at)
		VALUES (?, 'gocardless', 'session', 'Sandbox Finance', ?, ?, 1, 1)`,
		identifier[:], SandboxCountry, SandboxInstitutionID); err != nil {
		t.Fatal(err)
	}
	start, err = f.service.StartAuthorization(ctx, SandboxInstitutionID, SandboxCountry, envelope.FormatUUID(identifier))
	if err != nil || !start.Renewal {
		t.Fatalf("renewal = %+v, %v", start, err)
	}
	for _, request := range f.mock.seen() {
		if request == "GET /api/v2/institutions/" {
			t.Fatal("the catalog was read")
		}
	}
}

// A sandbox connection made while the setting was on fetches nothing once it is off, and reaches no
// provider; with the setting on, it fetches.
func TestASandboxConnectionFetchesOnlyWithTheSetting(t *testing.T) {
	ctx := context.Background()
	f := newAuthFixture(t, "https://connector.example.com")
	identifier, key := [16]byte{5}, [16]byte{6}
	if _, err := f.database.ExecContext(ctx, `INSERT INTO bank_connections(
		id, provider, eb_session_id, aspsp_name, aspsp_country, institution_id, created_at, updated_at)
		VALUES (?, 'gocardless', 'session', 'Sandbox Finance', ?, ?, 1, 1)`,
		identifier[:], SandboxCountry, SandboxInstitutionID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.database.ExecContext(ctx, `INSERT INTO bank_accounts(
		source_account_key, connection_id, eb_account_uid, name, currency, iban_masked, created_at, updated_at)
		VALUES (?, ?, 'sandbox-account', 'Sandbox', 'EUR', '', 1, 1)`, key[:], identifier[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Transactions(ctx, "sandbox-account", "2026-01-01", "2026-01-31"); !errors.Is(err, banking.ErrNotConfigured) {
		t.Fatalf("transactions: %v", err)
	}
	if _, err := f.service.Balances(ctx, "sandbox-account", "EUR"); !errors.Is(err, banking.ErrNotConfigured) {
		t.Fatalf("balances: %v", err)
	}
	if seen := f.mock.seen(); len(seen) != 0 {
		t.Fatalf("a refused fetch reached the provider: %v", seen)
	}
	// Control: with the setting, the same account is fetched.
	f.service.allowSandbox = true
	_, _ = f.service.Transactions(ctx, "sandbox-account", "2026-01-01", "2026-01-31")
	if len(f.mock.seen()) == 0 {
		t.Fatal("with the setting on, the fetch did not reach the provider")
	}
}

func TestStartAuthorizationHoldsTheSharedLifecycleLock(t *testing.T) {
	f := newAuthFixture(t, "https://connector.example.com")
	f.service.lifecycle.Lock()
	done := make(chan struct{})
	go func() {
		_, _ = f.service.StartAuthorization(context.Background(), "BANK_LU", "LU", "")
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("authorization start ran without the lifecycle lock")
	case <-time.After(100 * time.Millisecond):
	}
	f.service.lifecycle.Unlock()
	<-done
}

func TestStartAuthorizationDoesNotClaimOtherProviderStates(t *testing.T) {
	f := newAuthFixture(t, "https://connector.example.com")
	if _, err := f.service.StartAuthorization(context.Background(), "BANK_LU", "LU", ""); err != nil {
		t.Fatal(err)
	}
	digest := tokenDigest(bytes.Repeat([]byte{7}, 32))
	if _, err := banking.ClaimState(context.Background(), f.database, "enable_banking", digest, authNow); !errors.Is(err, banking.ErrStateNotClaimable) {
		t.Fatalf("cross-provider claim err = %v", err)
	}
	if _, err := banking.ClaimState(context.Background(), f.database, "gocardless", digest, authNow); err != nil {
		t.Fatalf("own claim err = %v", err)
	}
}
