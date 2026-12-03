package adminweb

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"io/fs"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/ebfake"
	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/keys"
	"github.com/ierdnaikme/ledgernode-bridge/internal/limits"
	"github.com/ierdnaikme/ledgernode-bridge/internal/providers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

var (
	publicKeyRE   = regexp.MustCompile(`(?s)-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----\n?`)
	fingerprintRE = regexp.MustCompile(`Key fingerprint</dt><dd class="mono">([0-9a-f]{64})<`)
)

// storedPrivateKeyDER reads the made key's private half from the vault, as only the vault process can.
func storedPrivateKeyDER(t *testing.T, root vaultfs.Root, fingerprint string) []byte {
	t.Helper()
	ctx := context.Background()
	v, err := vault.Open(ctx, root, vault.Passphrase([]byte(testPass)), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = v.Close() }()
	var f keys.Fingerprint
	rows, err := v.DB().QueryContext(ctx, `SELECT fingerprint FROM enable_banking_keys`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var b []byte
		_ = rows.Scan(&b)
		copy(f[:], b)
	}
	_ = rows.Close()
	if f.String() != fingerprint {
		t.Fatalf("stored key %s, page says %s", f, fingerprint)
	}
	key, _, err := keys.NewProtectedEnableBankingKeys(v.DB().DB, nil).Load(ctx, f)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestEnableBankingKeyIsMadeInTheVaultAndNeverLeavesIt(t *testing.T) {
	clk := newFakeClock()
	root := newTestVault(t, testPass)
	fake := ebfake.New()
	t.Cleanup(fake.Close)
	var logs bytes.Buffer
	srv, _, _ := newTestServerWith(t, root, clk, limits.New(clk.Now),
		Config{Log: log.New(&logs, "", 0), Providers: providers.Config{EnableBankingAPI: fake.URL()}})
	a := signIn(t, srv.Handler(front.AdminPort), testPass)

	if body := a.get("/ui/eb").Body.String(); !strings.Contains(body, `action="/ui/eb/key"`) || strings.Contains(body, "PUBLIC KEY") {
		t.Fatalf("before the key: %q", body)
	}
	body := a.post("/ui/eb/key", nil).Body.String()
	pub := publicKeyRE.FindString(strings.ReplaceAll(body, "&#43;", "+"))
	m := fingerprintRE.FindStringSubmatch(body)
	if pub == "" || m == nil || !strings.Contains(body, "https://bridge.example.com/eb/callback") {
		t.Fatalf("after making the key: %q", body)
	}
	fingerprint := m[1]

	// The fingerprint stays across opens, and across a new vault process.
	if again := fingerprintRE.FindStringSubmatch(a.get("/ui/eb").Body.String()); again == nil || again[1] != fingerprint {
		t.Fatalf("fingerprint changed between opens: %v", again)
	}
	srv2, _, _ := newTestServerWith(t, root, clk, limits.New(clk.Now), Config{Providers: providers.Config{EnableBankingAPI: fake.URL()}})
	b := signIn(t, srv2.Handler(front.AdminPort), testPass)
	if again := fingerprintRE.FindStringSubmatch(b.get("/ui/eb").Body.String()); again == nil || again[1] != fingerprint {
		t.Fatalf("fingerprint changed in a new process: %v", again)
	}

	// An application id the fake doesn't know is refused, and one registered with the pasted key works.
	if body := a.post("/ui/eb/app", url.Values{"application_id": {"app-1"}}).Body.String(); !strings.Contains(body, "refused this application id") {
		t.Fatalf("unregistered: %q", body)
	}
	if err := fake.Register("app-1", pub, "https://bridge.example.com/eb/callback"); err != nil {
		t.Fatal(err)
	}
	body = a.post("/ui/eb/app", url.Values{"application_id": {"app-1"}}).Body.String()
	if !strings.Contains(body, "accepted the application id") || !strings.Contains(body, "Ready") || !strings.Contains(body, "Redirect URL registered</dt><dd>Yes") {
		t.Fatalf("registered: %q", body)
	}

	// The private key appears in no page, no log and no file: the database is encrypted, so not even
	// it holds the key's bytes in the clear.
	der := storedPrivateKeyDER(t, root, fingerprint)
	b64 := base64.StdEncoding.EncodeToString(der)
	needles := [][]byte{[]byte("PRIVATE KEY"), der[len(der)-64:], []byte(b64[len(b64)-80 : len(b64)-16])}
	for _, page := range []string{a.get("/ui/eb").Body.String(), body} {
		for _, n := range needles {
			if strings.Contains(page, string(n)) {
				t.Fatalf("a page holds the private key (%q)", n[:8])
			}
		}
	}
	for _, n := range needles {
		if bytes.Contains(logs.Bytes(), n) {
			t.Fatal("the log holds the private key")
		}
	}
	files := 0
	for _, dir := range []string{root.Data, root.Identity} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(path) //nolint:gosec // the test's own temp dirs
			if err != nil {
				return err
			}
			files++
			for _, n := range needles {
				if bytes.Contains(b, n) {
					t.Errorf("%s holds the private key", path)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files == 0 {
		t.Fatal("control: no file was searched")
	}
}
