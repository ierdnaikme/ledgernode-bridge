package eb

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/banking"
)

func authorizeForDisconnect(t testing.TB, flow authorizedFlow, sessionID string) AuthorizationResult {
	t.Helper()
	_, stateValue := flow.start(t, "")
	flow.session(t, sessionID, []map[string]any{
		account("uid-1", "Everyday", "EUR", "hash-1", "FI2112345600000785"),
	}, "2026-11-04T15:00:00Z")
	result, err := flow.service.CompleteAuthorization(context.Background(), stateValue, "code-1")
	if err != nil {
		t.Fatal(err)
	}

	return result
}

func TestDisconnectRevokesAndRetainsSourceState(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)
	connection := authorizeForDisconnect(t, flow, "session/1")
	flow.mock.respond("/sessions/session%2F1", `{}`)

	result, err := flow.connections().Disconnect(context.Background(), connection.ConnectionID)
	if err != nil {
		t.Fatal(err)
	}
	if result.Connections != 1 || result.RevocationConfirmed != 1 || result.RevocationUnconfirmed != 0 {
		t.Fatalf("disconnect result = %+v", result)
	}
	request := flow.mock.lastRequest(t)
	if request.Method != http.MethodDelete || request.Path != "/sessions/session%2F1" {
		t.Fatalf("revocation request = %s %s", request.Method, request.Path)
	}
	connections, err := flow.connections().Connections(context.Background())
	if err != nil || len(connections) != 1 {
		t.Fatalf("connections = %+v, %v", connections, err)
	}
	if connections[0].DisconnectedAt == nil || !connections[0].RevocationConfirmed || connections[0].Accounts != 1 {
		t.Fatalf("disconnected connection = %+v", connections[0])
	}
	var retainedAccounts int
	if err := flow.database.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM bank_accounts").Scan(&retainedAccounts); err != nil {
		t.Fatal(err)
	}
	if retainedAccounts != 1 {
		t.Fatalf("retained accounts = %d", retainedAccounts)
	}
	var storedSession string
	if err := flow.database.QueryRowContext(context.Background(), "SELECT eb_session_id FROM bank_connections").Scan(&storedSession); err != nil {
		t.Fatal(err)
	}
	if storedSession != banking.DisconnectedSessionID {
		t.Fatalf("session credential was retained: %q", storedSession)
	}
	if _, err := flow.connections().Disconnect(context.Background(), connection.ConnectionID); !errors.Is(err, ErrConnectionDisconnected) {
		t.Fatalf("repeat disconnect error = %v", err)
	}
}

func TestDisconnectContinuesWhenRemoteRevocationIsUnconfirmed(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)
	connection := authorizeForDisconnect(t, flow, "session-1")
	flow.mock.fail("/sessions/session-1", http.StatusInternalServerError, `{"error":"ASPSP_ERROR"}`)

	result, err := flow.connections().Disconnect(context.Background(), connection.ConnectionID)
	if err != nil {
		t.Fatal(err)
	}
	if result.RevocationConfirmed != 0 || result.RevocationUnconfirmed != 1 {
		t.Fatalf("disconnect result = %+v", result)
	}
	connections, err := flow.connections().Connections(context.Background())
	if err != nil || connections[0].DisconnectedAt == nil || connections[0].RevocationConfirmed {
		t.Fatalf("connections = %+v, %v", connections, err)
	}
}

func TestReconnectReusesDurableIdentityAndInvalidatesPendingCallbacks(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)
	connection := authorizeForDisconnect(t, flow, "session-1")
	var sourceKey []byte
	if err := flow.database.QueryRowContext(context.Background(), "SELECT source_account_key FROM bank_accounts").Scan(&sourceKey); err != nil {
		t.Fatal(err)
	}

	_, pendingState := flow.start(t, connection.ConnectionID)
	flow.mock.respond("/sessions/session-1", `{}`)
	if _, err := flow.connections().Disconnect(context.Background(), connection.ConnectionID); err != nil {
		t.Fatal(err)
	}
	if _, err := flow.service.CompleteAuthorization(context.Background(), pendingState, "stale-code"); !errors.Is(err, ErrInvalidAuthorization) {
		t.Fatalf("pending callback error = %v", err)
	}

	_, reconnectState := flow.start(t, connection.ConnectionID)
	flow.session(t, "session-2", []map[string]any{
		account("uid-2", "Everyday", "EUR", "hash-1", "FI2112345600000785"),
	}, "2027-02-01T00:00:00Z")
	reconnected, err := flow.service.CompleteAuthorization(context.Background(), reconnectState, "code-2")
	if err != nil {
		t.Fatal(err)
	}
	if reconnected.ConnectionID != connection.ConnectionID || reconnected.Matched != 1 {
		t.Fatalf("reconnect result = %+v", reconnected)
	}
	var reconnectedKey []byte
	var disconnected any
	if err := flow.database.QueryRowContext(context.Background(), `
		SELECT a.source_account_key, c.disconnected_at
		FROM bank_accounts a JOIN bank_connections c ON c.id = a.connection_id
	`).Scan(&reconnectedKey, &disconnected); err != nil {
		t.Fatal(err)
	}
	if string(reconnectedKey) != string(sourceKey) || disconnected != nil {
		t.Fatalf("reconnect identity changed or remained disconnected: key=%x state=%v", reconnectedKey, disconnected)
	}
}

func TestDisconnectAllAppliesEveryLocalTransition(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)
	first := authorizeForDisconnect(t, flow, "session-1")
	identifier, err := flow.service.randomUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := flow.database.ExecContext(context.Background(), `
		INSERT INTO bank_connections(id, eb_session_id, aspsp_name, aspsp_country, created_at, updated_at)
		VALUES (?, 'session-2', 'Second Bank', 'FI', ?, ?)
	`, identifier[:], testNow.Unix(), testNow.Unix()); err != nil {
		t.Fatal(err)
	}
	flow.mock.respond("/sessions/session-1", `{}`)
	flow.mock.fail("/sessions/session-2", http.StatusNotImplemented, `{}`)

	result, err := flow.connections().DisconnectAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.Connections != 2 || result.RevocationConfirmed != 1 || result.RevocationUnconfirmed != 1 {
		t.Fatalf("disconnect-all result = %+v (first %s)", result, first.ConnectionID)
	}
	var active int
	if err := flow.database.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM bank_connections WHERE disconnected_at IS NULL").Scan(&active); err != nil {
		t.Fatal(err)
	}
	if active != 0 {
		t.Fatalf("active connections = %d", active)
	}
}

func TestDisconnectFinishesLocallyAfterProviderContextCancellation(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)
	connection := authorizeForDisconnect(t, flow, "session-1")
	ctx, cancel := context.WithCancel(context.Background())
	flow.mock.handle("/sessions/session-1", func(writer http.ResponseWriter, _ *http.Request) {
		cancel()
		writer.WriteHeader(http.StatusInternalServerError)
	})

	result, err := flow.connections().Disconnect(ctx, connection.ConnectionID)
	if err != nil {
		t.Fatal(err)
	}
	if result.Connections != 1 || result.RevocationUnconfirmed != 1 {
		t.Fatalf("disconnect result = %+v", result)
	}
	connections, err := flow.connections().Connections(context.Background())
	if err != nil || connections[0].DisconnectedAt == nil {
		t.Fatalf("connections = %+v, %v", connections, err)
	}
}

func TestDisconnectAllInvalidatesPendingFlowWithoutActiveConnections(t *testing.T) {
	t.Parallel()
	flow := newAuthorizedFlow(t)
	_, pendingState := flow.start(t, "")

	result, err := flow.connections().DisconnectAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.Connections != 0 {
		t.Fatalf("disconnect result = %+v", result)
	}
	if _, err := flow.service.CompleteAuthorization(context.Background(), pendingState, "late-code"); !errors.Is(err, ErrInvalidAuthorization) {
		t.Fatalf("pending callback error = %v", err)
	}
}
