package eb

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/keys"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state/statetest"
)

// testApplicationKeyDER is the shared Enable Banking test key, a 2048-bit RSA key in PKCS#8, as
// base64. It is a published test key and must never be used for a real application. The tests
// build its PEM text at run time, so the tree holds no PEM private-key block.
const testApplicationKeyDER = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDHLuqsR2ab42dCbSCQl9bh25p0SsMf9Mw6eCUJyo9nh1t/" +
	"+l722bCnYmGCtlg0yIPdMqu3OhOB301CLQf4vEMRgEPRglMdY4z/xYVzebaQJVUT/SDpfQBVNgh6N1+1/Qg9X+dLwS3/Mvd/" +
	"4V1fxLEqRP1CD9+exXA236cIgE4lgpEZKfN3L6G/Qyl/joUHN2+SkJPlxafF3+pziR7sg61yCj7hDYmO5Zl7TIYV8xi4InHp" +
	"Oc0lRY5EYlYOdbJwLwkleTkhmYL/KN6lKn1E9NYji6DmVlP59WZJ7XhNW6xQKVyycyyh8lUBv1rp1RlQMLxL9/Nxdqop00Y1" +
	"iwKIrgevAgMBAAECggEABak+X5R373Olz6wtAhm5Wxn+vdISJv+yKPHukOSs8WhWIBZhnz/OAYk49ETHz62TRzTVeekF/Omi" +
	"gdWoewKpdVSL7jx3WEfSuMJIagvKNeFEaxkFV8gxu4+ZlhT/fLtVrJ45LgdY41PzgjL0OxtACHowKIctoo7srY1Aa2waIdQT" +
	"V+PyJIbb1GH7YcmOfMF0A5Z2344GUU+GKXIAJqlkSjPgUowuvhD8EqAwI5tzApuc6msEVrCWrFDvfldZj+LhHOqjTHsWUwxN" +
	"8LBvYlptyamAoTRgo2i0myUI7bDa7g842eMpqg9Zqo+/qodxcBW9ifFXpQV8NRCUqPOLjCIMwQKBgQDlaeiAn0O5eClVAelK" +
	"QytJFnlezs/KYoeo1xn1uOvb0R/2/sFMz7kjWqFn4cf+0SYGknshm+Nw/FEKZ+RKYzBgXnsDZdPPuHrPrcSJ4k3RGpgcVt16" +
	"X272wr2bv/IK8oV8hdPuBBeXjgJ651/b+644Mo3AqGA6/Q2+puCq6Co/uQKBgQDeRCb25s90YoXL6Oacq4AKq8Lw05WVpT6s" +
	"fuiektqqeAcSCroCh96nG947L3Xftm5IbO1i6xx5ssXSnza2CXPNRaci+tlJ+wDAZh8F4HqnYb3gi9oV7BHi/v11MP4pHqxF" +
	"is+APDniY5nAXF9v+NCKX5Htve/3WHXDFg8Pp3EmpwKBgQCDvf0Bl/QpVwLNSUqyFb6OuzQ5qKQVAd4LrHLA9E+lrQMhMQzK" +
	"UmNsFQipgjP6dhrTHV1OYJoM8SiMxDqKKUnHnZogymIHYFZOWuiJkgbD9PSzGYMYWiN72ztNbL3PYZQcfTHF9l2h77Am6iXX" +
	"S0GyDf3vTAHu/hDdkjFkk+xnKQKBgQDOLjZe7vkeo44t+5yBVO3v+ClbsUqfiKw843TyNJQ3ciRM7jpiwpseNVHPYVVc8yQW" +
	"d0U2b5b4pYewvBTKhLYxgx1p63zJjdfConjAwN3Gi3rR46mokFZ/Vb7UiWAb0OJJmFyoPjYL9gzYTlgRzKPW2JTMD1edASgs" +
	"kjfic5cZHQKBgH0J6u5/VoyvOa0BXQ6A6D/73Jhq+HbNBPYSI+pCFotfYXeooM12b0t6+Ezf9bNj0grgSG/5kzcPcQtBByoK" +
	"UyonfRcxNHEZIS/vg2JAZsivwBF6VfnZg/lVw96/pxSr8B8mTP2SJG+SDDH0nlsXRgzMtCyvZZ7iVwiEc5HLPBLQ"

// testApplicationKey is the PEM text of testApplicationKeyDER.
var testApplicationKey = testPEM("PRIVATE KEY", testApplicationKeyDER)

// testPEM wraps base64 content in PEM armour with the given label.
func testPEM(label, content string) string {
	der, err := base64.StdEncoding.DecodeString(content)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der}))
}

const testApplicationID = "app-1234"

var testNow = time.Date(2026, time.August, 6, 15, 0, 0, 0, time.UTC)

// recordedRequest captures what the connector actually sent, so tests can assert the absence of
// PSU headers as directly as they assert the presence of the bearer token.
type recordedRequest struct {
	Method string
	Path   string
	Query  url.Values
	Header http.Header
	Body   string
}

type mockEnableBanking struct {
	mutex     sync.Mutex
	server    *httptest.Server
	requests  []recordedRequest
	handlers  map[string]http.HandlerFunc
	responses map[string]string
	statuses  map[string]int
}

func newMockEnableBanking(t testing.TB) *mockEnableBanking {
	t.Helper()
	mock := &mockEnableBanking{
		handlers:  make(map[string]http.HandlerFunc),
		responses: make(map[string]string),
		statuses:  make(map[string]int),
	}
	mock.server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(request.Body, 1<<20))
		// The escaped path is what the connector actually put on the wire, so percent-encoding of
		// provider identifiers stays visible to assertions.
		path := request.URL.EscapedPath()
		mock.mutex.Lock()
		mock.requests = append(mock.requests, recordedRequest{
			Method: request.Method,
			Path:   path,
			Query:  request.URL.Query(),
			Header: request.Header.Clone(),
			Body:   string(body),
		})
		handler, hasHandler := mock.handlers[path]
		status, hasStatus := mock.statuses[path]
		response, hasResponse := mock.responses[path]
		mock.mutex.Unlock()
		if hasHandler {
			handler(writer, request)
			return
		}
		if !hasStatus {
			status = http.StatusOK
		}
		if !hasResponse {
			writer.WriteHeader(http.StatusNotFound)
			_, _ = writer.Write([]byte(`{"error":"NOT_FOUND"}`))
			return
		}
		writer.WriteHeader(status)
		_, _ = writer.Write([]byte(response))
	}))
	t.Cleanup(mock.server.Close)

	return mock
}

func (m *mockEnableBanking) respond(path, body string) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.responses[path] = body
}

func (m *mockEnableBanking) fail(path string, status int, body string) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.statuses[path] = status
	m.responses[path] = body
}

func (m *mockEnableBanking) handle(path string, handler http.HandlerFunc) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.handlers[path] = handler
}

func (m *mockEnableBanking) lastRequest(t testing.TB) recordedRequest {
	t.Helper()
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if len(m.requests) == 0 {
		t.Fatal("no request was recorded")
	}

	return m.requests[len(m.requests)-1]
}

func testKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	privateKey, _, err := keys.ParseEnableBankingKey([]byte(testApplicationKey))
	if err != nil {
		t.Fatal(err)
	}

	return privateKey
}

// newTestService builds the real service against a real state database and a mock provider.
func newTestService(t testing.TB, mock *mockEnableBanking) (*Service, *sql.DB, string) {
	t.Helper()
	dataDirectory := filepath.Join(t.TempDir(), "data")
	database, err := statetest.Open(dataDirectory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	baseURL := ""
	if mock != nil {
		baseURL = mock.server.URL
	}
	service, err := NewService(database, dataDirectory, Config{
		Now:        func() time.Time { return testNow },
		Random:     rand.Reader,
		APIBaseURL: baseURL,
		HTTPClient: &http.Client{Timeout: 5 * time.Second},
		KeyStore:   keys.NewProtectedEnableBankingKeys(database, func() time.Time { return testNow }),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := state.SetSetting(
		context.Background(), database, state.ConnectorBaseURLKey,
		"https://connector.example.ts.net", testNow,
	); err != nil {
		t.Fatal(err)
	}

	return service, database, dataDirectory
}

func installTestCredentials(t testing.TB, service *Service, mock *mockEnableBanking) {
	t.Helper()
	mock.respond("/application", `{"name":"Test app","environment":"SANDBOX","active":true}`)
	if _, err := service.InstallCredentials(
		context.Background(), testApplicationID, []byte(testApplicationKey),
	); err != nil {
		t.Fatal(err)
	}
}

func mustJSON(t testing.TB, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}

	return string(encoded)
}
