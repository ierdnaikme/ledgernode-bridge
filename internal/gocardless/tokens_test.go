package gocardless

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const secretIDValue, secretKeyValue = "id-1234", "key-super-secret"

func fixedSecrets(context.Context) (string, string, error) { return secretIDValue, secretKeyValue, nil }

type tokenServer struct {
	*httptest.Server
	mints atomic.Int32
	// status and access are read per request.
	mu      sync.Mutex
	status  int
	body    string
	lastReq []byte
	auth    string
}

func newTokenServer(t *testing.T, status int, body string) *tokenServer {
	t.Helper()
	s := &tokenServer{status: status, body: body}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mints.Add(1)
		payload, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.lastReq, s.auth = payload, r.Header.Get("Authorization")
		status, body := s.status, s.body
		s.mu.Unlock()
		if r.URL.Path != "/api/v2/token/new/" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)

	return s
}

func (s *tokenServer) set(status int, body string) {
	s.mu.Lock()
	s.status, s.body = status, body
	s.mu.Unlock()
}

const goodToken = `{"access":"tok-abc","access_expires":86400,"refresh":"refresh-zzz","refresh_expires":2592000}`

func TestTokenManagerMintsOnceAcrossConcurrentCallers(t *testing.T) {
	server := newTokenServer(t, 200, goodToken)
	manager := NewTokenManager(NewClient(nil, ClientConfig{BaseURL: server.URL}), fixedSecrets, nil)

	var group sync.WaitGroup
	for range 32 {
		group.Add(1)
		go func() {
			defer group.Done()
			token, err := manager.Token(context.Background())
			if err != nil || token != "tok-abc" {
				t.Errorf("Token = %q, %v", token, err)
			}
		}()
	}
	group.Wait()
	if got := server.mints.Load(); got != 1 {
		t.Fatalf("mints = %d, want 1", got)
	}
	if !bytes.Contains(server.lastReq, []byte(`"secret_id":"id-1234"`)) || server.auth != "" {
		t.Fatalf("request = %s, auth = %q", server.lastReq, server.auth)
	}
}

func TestTokenManagerRemintsAfterExpiry(t *testing.T) {
	server := newTokenServer(t, 200, `{"access":"tok-abc","access_expires":3600}`)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	manager := NewTokenManager(NewClient(nil, ClientConfig{BaseURL: server.URL}), fixedSecrets,
		func() time.Time { return now })

	for range 2 {
		if _, err := manager.Token(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if got := server.mints.Load(); got != 1 {
		t.Fatalf("mints before expiry = %d, want 1", got)
	}
	now = now.Add(time.Hour)
	if _, err := manager.Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := server.mints.Load(); got != 2 {
		t.Fatalf("mints after expiry = %d, want 2", got)
	}
}

func TestTokenManagerNeverCachesFailure(t *testing.T) {
	server := newTokenServer(t, 401, `{"summary":"No active account found"}`)
	manager := NewTokenManager(NewClient(nil, ClientConfig{BaseURL: server.URL}), fixedSecrets, nil)

	if _, err := manager.Token(context.Background()); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("first err = %v, want credentials", err)
	}
	server.set(200, goodToken)
	token, err := manager.Token(context.Background())
	if err != nil || token != "tok-abc" {
		t.Fatalf("retry = %q, %v", token, err)
	}
	if got := server.mints.Load(); got != 2 {
		t.Fatalf("mints = %d, want 2", got)
	}
}

func TestTokenManagerRejectsBadTokenResponsesAndLeaksNothing(t *testing.T) {
	for _, body := range []string{
		`{"access":"","access_expires":3600}`,
		`{"access":"has space","access_expires":3600}`,
		`{"access":"tok","access_expires":0}`,
		`{"access":"tok"}`,
		`{"access":"` + strings.Repeat("a", maxTokenLength+1) + `","access_expires":60}`,
		`not json`,
	} {
		server := newTokenServer(t, 200, body)
		manager := NewTokenManager(NewClient(nil, ClientConfig{BaseURL: server.URL}), fixedSecrets, nil)
		_, err := manager.Token(context.Background())
		if !errors.Is(err, ErrMalformedResponse) {
			t.Errorf("body %.30q: err = %v, want malformed", body, err)
		}
		if err != nil && (strings.Contains(err.Error(), secretKeyValue) || strings.Contains(err.Error(), "tok")) {
			t.Errorf("error leaks: %v", err)
		}
	}
}

func TestTokenManagerSecretsErrors(t *testing.T) {
	server := newTokenServer(t, 200, goodToken)
	client := NewClient(nil, ClientConfig{BaseURL: server.URL})
	absent := func(context.Context) (string, string, error) { return "", "", ErrNotConfigured }
	if _, err := NewTokenManager(client, absent, nil).Token(context.Background()); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("err = %v, want not_configured", err)
	}
	if _, err := NewTokenManager(client, nil, nil).Token(context.Background()); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("nil secrets err = %v, want not_configured", err)
	}
	if server.mints.Load() != 0 {
		t.Fatal("minted without secrets")
	}
}

func TestValidateSecretsDoesNotCache(t *testing.T) {
	server := newTokenServer(t, 200, goodToken)
	client := NewClient(nil, ClientConfig{BaseURL: server.URL})
	if err := ValidateSecrets(context.Background(), client, "a", "b"); err != nil {
		t.Fatal(err)
	}
	server.set(403, ``)
	err := ValidateSecrets(context.Background(), client, "a", "b")
	if !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("err = %v, want credentials", err)
	}
	if strings.Contains(err.Error(), "tok-abc") || strings.Contains(err.Error(), "b") && strings.Contains(err.Error(), secretKeyValue) {
		t.Fatalf("error leaks: %v", err)
	}
}

func TestTokenSourceFeedsClientBearer(t *testing.T) {
	var seen atomic.Value
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/token/new/" {
			_, _ = w.Write([]byte(goodToken))
			return
		}
		seen.Store(r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(api.Close)
	config := ClientConfig{BaseURL: api.URL}
	manager := NewTokenManager(NewClient(nil, config), fixedSecrets, nil)
	client := NewClient(manager, config)
	if err := client.call(context.Background(), endpointInstitutions, "GET", "/api/v2/institutions/", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if seen.Load() != "Bearer tok-abc" {
		t.Fatalf("Authorization = %v", seen.Load())
	}
}
