package eb

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestInstallStoresOnlyAfterLiveValidation(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, database, _ := newTestService(t, mock)

	mock.fail("/application", http.StatusUnauthorized, `{"error":"WRONG_CREDENTIALS_PROVIDED"}`)
	if _, err := service.InstallCredentials(
		context.Background(), testApplicationID, []byte(testApplicationKey),
	); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("rejected credentials error = %v", err)
	}
	if n := len(storedKeyVersions(t, database)); n != 0 {
		t.Fatal("a rejected key must never reach the key store")
	}
	status, err := service.CredentialStatus(context.Background())
	if err != nil || status.Configured {
		t.Fatalf("status = %+v, %v", status, err)
	}

	mock.statuses["/application"] = http.StatusOK
	mock.respond("/application", `{"name":"Test app","environment":"SANDBOX","active":true,`+
		`"redirect_urls":["https://connector.example.ts.net/eb/callback"]}`)
	check, err := service.InstallCredentials(
		context.Background(), testApplicationID, []byte(testApplicationKey),
	)
	if err != nil {
		t.Fatal(err)
	}
	if !check.Status.Configured || check.ApplicationName != "Test app" || check.Environment != "SANDBOX" {
		t.Fatalf("check = %+v", check)
	}
	if !check.CallbackKnown || !check.CallbackRegistered {
		t.Fatalf("callback registration = %+v", check)
	}
	if check.CallbackURL != "https://connector.example.ts.net/eb/callback" {
		t.Fatalf("callback URL = %q", check.CallbackURL)
	}
	stored := storedKeyVersions(t, database)
	if len(stored) != 1 {
		t.Fatalf("stored key versions = %d", len(stored))
	}
	if _, err := x509.ParsePKCS8PrivateKey(stored[0]); err != nil {
		t.Fatalf("the stored key is not PKCS#8: %v", err)
	}
	if check.Status.Fingerprint == "" || strings.Contains(check.Status.Fingerprint, "PRIVATE") {
		t.Fatalf("fingerprint = %q", check.Status.Fingerprint)
	}
}

func TestInstallRejectsUnusableInput(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, _, _ := newTestService(t, mock)
	mock.respond("/application", `{"name":"Test app"}`)

	if _, err := service.InstallCredentials(
		context.Background(), "app id with spaces", []byte(testApplicationKey),
	); !errors.Is(err, ErrInvalidApplicationID) {
		t.Fatalf("application ID error = %v", err)
	}
	if _, err := service.InstallCredentials(
		context.Background(), testApplicationID, []byte(armour("PRIVATE KEY", "nope")),
	); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("key error = %v", err)
	}
	if len(mock.requests) != 0 {
		t.Fatal("invalid local input must not reach the provider")
	}
}

func TestInactiveApplicationIsRejected(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, _, _ := newTestService(t, mock)
	mock.respond("/application", `{"name":"Test app","active":false}`)
	if _, err := service.InstallCredentials(
		context.Background(), testApplicationID, []byte(testApplicationKey),
	); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("inactive application error = %v", err)
	}
}

func TestUnregisteredCallbackURLIsReported(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, _, _ := newTestService(t, mock)
	mock.respond("/application", `{"name":"Test app","redirect_urls":["https://elsewhere.example/eb/callback"]}`)
	check, err := service.InstallCredentials(
		context.Background(), testApplicationID, []byte(testApplicationKey),
	)
	if err != nil {
		t.Fatal(err)
	}
	if !check.CallbackKnown || check.CallbackRegistered {
		t.Fatalf("callback registration = %+v", check)
	}
}

func TestDestroyRemovesKeyAndRow(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, database, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)

	if err := service.DestroyCredentials(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(storedKeyVersions(t, database)); n != 0 {
		t.Fatalf("%d destroyed key versions remain", n)
	}
	var rows int
	if err := database.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM eb_credentials").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("credential rows after destroy = %d", rows)
	}
	status, err := service.CredentialStatus(context.Background())
	if err != nil || status.Configured {
		t.Fatalf("status after destroy = %+v, %v", status, err)
	}
	// Destroying twice is a safe recovery operation, not an error.
	if err := service.DestroyCredentials(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Banks(context.Background(), "FI"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("post-destroy call error = %v", err)
	}
}

func TestHalfDestroyedCredentialsReadAsUnconfigured(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, database, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)
	if n := len(storedKeyVersions(t, database)); n != 1 {
		t.Fatalf("stored key versions = %d", n)
	}
	if _, err := database.ExecContext(context.Background(), "DELETE FROM enable_banking_keys"); err != nil {
		t.Fatal(err)
	}
	status, err := service.CredentialStatus(context.Background())
	if err != nil || status.Configured {
		t.Fatalf("status = %+v, %v", status, err)
	}
	if _, err := service.VerifyCredentials(context.Background()); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("verify error = %v", err)
	}
}

func TestCredentialDatabaseFailuresPreserveTheActiveKey(t *testing.T) {
	t.Parallel()
	mock := newMockEnableBanking(t)
	service, database, _ := newTestService(t, mock)
	installTestCredentials(t, service, mock)
	before, err := service.CredentialStatus(context.Background())
	if err != nil || !before.Configured {
		t.Fatalf("initial status = %+v, %v", before, err)
	}
	if _, err := database.ExecContext(context.Background(), `
		CREATE TRIGGER fail_credential_update
		BEFORE UPDATE ON eb_credentials
		BEGIN
			SELECT RAISE(ABORT, 'injected credential update failure');
		END
	`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.InstallCredentials(
		context.Background(), testApplicationID, generatedApplicationKey(t),
	); err == nil {
		t.Fatal("injected credential update unexpectedly succeeded")
	}
	after, err := service.CredentialStatus(context.Background())
	if err != nil || after.Fingerprint != before.Fingerprint || !after.Configured {
		t.Fatalf("active credential changed after database failure: %+v, %v", after, err)
	}
	if n := len(storedKeyVersions(t, database)); n != 1 {
		t.Fatalf("failed replacement left %d key versions", n)
	}
	if _, err := database.ExecContext(context.Background(), "DROP TRIGGER fail_credential_update"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(context.Background(), `
		CREATE TRIGGER fail_credential_delete
		BEFORE DELETE ON eb_credentials
		BEGIN
			SELECT RAISE(ABORT, 'injected credential delete failure');
		END
	`); err != nil {
		t.Fatal(err)
	}
	if err := service.DestroyCredentials(context.Background()); err == nil {
		t.Fatal("injected credential delete unexpectedly succeeded")
	}
	afterDestroy, err := service.CredentialStatus(context.Background())
	if err != nil || afterDestroy.Fingerprint != before.Fingerprint || !afterDestroy.Configured {
		t.Fatalf("failed destroy disabled active credentials: %+v, %v", afterDestroy, err)
	}
	if n := len(storedKeyVersions(t, database)); n != 1 {
		t.Fatalf("failed destroy left %d key versions", n)
	}
}

func generatedApplicationKey(t testing.TB) []byte {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func storedKeyVersions(t testing.TB, database *sql.DB) [][]byte {
	t.Helper()
	rows, err := database.QueryContext(context.Background(), "SELECT private_key_pkcs8 FROM enable_banking_keys")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out [][]byte
	for rows.Next() {
		var key []byte
		if err := rows.Scan(&key); err != nil {
			t.Fatal(err)
		}
		out = append(out, key)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// armour wraps a body in PEM begin and end lines without decoding it, for malformed-key tests.
func armour(label, body string) string {
	return "-----BEGIN " + label + "-----\n" + body + "\n-----END " + label + "-----\n"
}
