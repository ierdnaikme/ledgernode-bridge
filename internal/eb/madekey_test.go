package eb

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/ebfake"
	"github.com/ierdnaikme/ledgernode-bridge/internal/keys"
	"github.com/ierdnaikme/ledgernode-bridge/internal/state/statetest"
)

// madeKeyService builds a service on db against the fake, as an open of the vault does.
func madeKeyService(t *testing.T, db *sql.DB, fake *ebfake.Server) *Service {
	t.Helper()
	now := func() time.Time { return testNow }
	s, err := NewService(db, "", Config{Now: now, APIBaseURL: fake.URL(), HTTPClient: &http.Client{Timeout: 5 * time.Second},
		KeyStore: keys.NewProtectedEnableBankingKeys(db, now), CallbackBaseURL: "https://bridge.example.com", KeyBits: 2048})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMadeKeyIsBridgesOwnAndOnlyItsPublicHalfLeaves(t *testing.T) {
	if MadeKeyBits != 4096 {
		t.Fatalf("Bridge makes %d-bit keys, want 4096", MadeKeyBits)
	}
	ctx := context.Background()
	db, err := statetest.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	fake := ebfake.New()
	t.Cleanup(fake.Close)
	s := madeKeyService(t, db, fake)
	for set, want := range map[int]int{0: 4096, 1024: 2048, 2048: 2048} {
		x, err := NewService(db, "", Config{KeyStore: keys.NewProtectedEnableBankingKeys(db, nil), KeyBits: set})
		if err != nil || x.keyBits != want {
			t.Fatalf("KeyBits %d makes %d-bit keys, want %d (%v)", set, x.keyBits, want, err)
		}
	}

	if _, ok, err := s.Key(ctx); ok || err != nil {
		t.Fatalf("a new database has a key: %v %v", ok, err)
	}
	if _, err := s.SetApplicationID(ctx, "app-1"); !errors.Is(err, ErrNoKey) {
		t.Fatalf("an application id before the key: %v", err)
	}
	made, err := s.MakeKey(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(made.PublicKeyPEM, "-----BEGIN PUBLIC KEY-----") || strings.Contains(made.PublicKeyPEM, "PRIVATE") {
		t.Fatalf("public half: %q", made.PublicKeyPEM)
	}
	if _, err := s.MakeKey(ctx, false); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("a second key without replace: %v", err)
	}

	// A service built again, as the next open builds it, keeps the key before any application id.
	again := madeKeyService(t, db, fake)
	k, ok, err := again.Key(ctx)
	if err != nil || !ok || k.Fingerprint != made.Fingerprint || k.PublicKeyPEM != made.PublicKeyPEM {
		t.Fatalf("after a new service: %v %v %+v", ok, err, k)
	}

	// Enable Banking refuses the id while no application holds the key (control below).
	if _, err := again.SetApplicationID(ctx, "app-1"); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("an unregistered application: %v", err)
	}
	if st, _ := again.CredentialStatus(ctx); st.Configured {
		t.Fatal("a refused application id was stored")
	}
	if err := fake.Register("app-1", made.PublicKeyPEM, "https://bridge.example.com/eb/callback"); err != nil {
		t.Fatal(err)
	}
	check, err := again.SetApplicationID(ctx, " app-1 ")
	if err != nil {
		t.Fatal(err)
	}
	if !check.Status.Configured || check.Status.ApplicationID != "app-1" || check.Status.Fingerprint != made.Fingerprint ||
		!check.CallbackRegistered || check.CallbackURL != "https://bridge.example.com/eb/callback" {
		t.Fatalf("check: %+v", check)
	}

	// Replacing makes a new key and drops the application id, which belonged to the old one.
	replaced, err := again.MakeKey(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if replaced.Fingerprint == made.Fingerprint {
		t.Fatal("the replaced key is the same key")
	}
	if st, _ := again.CredentialStatus(ctx); st.Configured {
		t.Fatal("the old application id survived the replacement")
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM enable_banking_keys`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("keys stored after replacing: %d %v", n, err)
	}
	if _, err := again.SetApplicationID(ctx, "app-1"); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("the old application with the new key: %v", err)
	}
}
