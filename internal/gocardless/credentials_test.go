package gocardless

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/state/statetest"
)

var credentialsNow = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

func newCredentialService(t *testing.T, server *tokenServer) *Service {
	t.Helper()
	database, err := statetest.Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })

	return NewService(database, Config{
		Now:        func() time.Time { return credentialsNow },
		APIBaseURL: server.URL,
		HTTPClient: &http.Client{Timeout: 5 * time.Second},
	})
}

func TestInstallStoresOnlyAfterLiveValidation(t *testing.T) {
	t.Parallel()
	server := newTokenServer(t, http.StatusUnauthorized, `{"summary":"Invalid token"}`)
	service := newCredentialService(t, server)
	ctx := context.Background()

	if _, err := service.InstallCredentials(ctx, secretIDValue, secretKeyValue); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("rejected install error = %v", err)
	}
	if status, err := service.CredentialStatus(ctx); err != nil || status.Configured {
		t.Fatalf("status after rejection = %+v, %v", status, err)
	}

	server.set(http.StatusOK, goodToken)
	status, err := service.InstallCredentials(ctx, " "+secretIDValue+" ", secretKeyValue)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Configured || status.SecretID != secretIDValue || len(status.Fingerprint) != 64 ||
		!status.InstalledAt.Equal(credentialsNow) {
		t.Fatalf("status = %+v", status)
	}
	if strings.Contains(status.Fingerprint, secretKeyValue) {
		t.Fatal("fingerprint must not contain the key")
	}
}

func TestFailedReplacementKeepsPreviousRow(t *testing.T) {
	t.Parallel()
	server := newTokenServer(t, http.StatusOK, goodToken)
	service := newCredentialService(t, server)
	ctx := context.Background()
	first, err := service.InstallCredentials(ctx, secretIDValue, secretKeyValue)
	if err != nil {
		t.Fatal(err)
	}

	server.set(http.StatusUnauthorized, `{}`)
	if _, err := service.InstallCredentials(ctx, "other-id", "other-key"); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("replacement error = %v", err)
	}
	after, err := service.CredentialStatus(ctx)
	if err != nil || after != first {
		t.Fatalf("status = %+v, %v; want %+v", after, err, first)
	}
}

func TestInstallRejectsMalformedSecretsWithoutCalling(t *testing.T) {
	t.Parallel()
	server := newTokenServer(t, http.StatusOK, goodToken)
	service := newCredentialService(t, server)
	cases := []struct {
		name, id, key string
		want          error
	}{
		{"empty id", "", "k", ErrInvalidSecretID},
		{"id with space", "a b", "k", ErrInvalidSecretID},
		{"id with underscore", "a_b", "k", ErrInvalidSecretID},
		{"id too long", strings.Repeat("a", 129), "k", ErrInvalidSecretID},
		{"empty key", "id", "", ErrInvalidSecretKey},
		{"key with space", "id", "a b", ErrInvalidSecretKey},
		{"key non-ASCII", "id", "café", ErrInvalidSecretKey},
		{"key too long", "id", strings.Repeat("k", 1025), ErrInvalidSecretKey},
	}
	for _, tc := range cases {
		if _, err := service.InstallCredentials(context.Background(), tc.id, tc.key); !errors.Is(err, tc.want) {
			t.Fatalf("%s: error = %v, want %v", tc.name, err, tc.want)
		}
	}
	if server.mints.Load() != 0 {
		t.Fatal("malformed secrets must be refused before any network call")
	}
}

func TestReplacingAndDestroyingDropTheCachedToken(t *testing.T) {
	t.Parallel()
	server := newTokenServer(t, http.StatusOK, goodToken)
	service := newCredentialService(t, server)
	ctx := context.Background()
	if _, err := service.InstallCredentials(ctx, secretIDValue, secretKeyValue); err != nil {
		t.Fatal(err)
	}
	if _, err := service.tokens.Token(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := service.tokens.Token(ctx); err != nil || server.mints.Load() != 2 {
		t.Fatalf("expected install mint + one cached mint, got %d, %v", server.mints.Load(), err)
	}

	if _, err := service.InstallCredentials(ctx, "new-id", "new-key"); err != nil {
		t.Fatal(err)
	}
	before := server.mints.Load()
	if _, err := service.tokens.Token(ctx); err != nil || server.mints.Load() != before+1 {
		t.Fatalf("replacement must force a re-mint: %d -> %d, %v", before, server.mints.Load(), err)
	}

	if err := service.DestroyCredentials(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := service.tokens.Token(ctx); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("token after destroy = %v", err)
	}
	if status, err := service.CredentialStatus(ctx); err != nil || status.Configured {
		t.Fatalf("status after destroy = %+v, %v", status, err)
	}
	if err := service.DestroyCredentials(ctx); err != nil {
		t.Fatalf("destroying nothing must succeed: %v", err)
	}
}

func TestVerifyCredentials(t *testing.T) {
	t.Parallel()
	server := newTokenServer(t, http.StatusOK, goodToken)
	service := newCredentialService(t, server)
	ctx := context.Background()
	if _, err := service.VerifyCredentials(ctx); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("verify without secrets = %v", err)
	}
	if _, err := service.InstallCredentials(ctx, secretIDValue, secretKeyValue); err != nil {
		t.Fatal(err)
	}
	if status, err := service.VerifyCredentials(ctx); err != nil || !status.Configured {
		t.Fatalf("verify = %+v, %v", status, err)
	}
	server.set(http.StatusUnauthorized, `{}`)
	if _, err := service.VerifyCredentials(ctx); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("verify against revoked secrets = %v", err)
	}
	if status, _ := service.CredentialStatus(ctx); !status.Configured {
		t.Fatal("a failed verify must not remove the row")
	}
}
