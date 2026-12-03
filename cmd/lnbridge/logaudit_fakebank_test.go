//go:build fakebank

package main

import (
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/ebfake"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gcfake"
)

// The log audit (scripts/audit-logs.sh) runs TestCallbacksLeaveNoSecretInTheLogs with LNB_AUDIT_DIR
// set: the test then writes every log line and every file Bridge wrote, with the values it must never
// write down, and the script searches the one for the other. With LNB_AUDIT_PLANT=1 front logs a
// state on purpose, and the search must find it.

var auditPublicKeyRE = regexp.MustCompile(`(?s)-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----\n?`)

// browser is a signed-in admin browser over real HTTP to 8788.
type browser struct {
	t      *testing.T
	addr   string
	cookie *http.Cookie
	csrf   string
}

const (
	auditHost   = "bridge-admin.example.com"
	auditOrigin = "https://bridge-admin.example.com"
	auditIP     = "198.51.100.40"
)

func signInOverHTTP(t *testing.T, addr, pass string) *browser {
	t.Helper()
	resp := adminDo(t, addr, "GET", "/ui/login", auditHost, "", auditIP, nil, nil)
	formCookie := cookieByName(t, resp.cookies, "__Host-lnbridge_form_csrf")
	resp = adminDo(t, addr, "POST", "/ui/login", auditHost, auditOrigin, auditIP, []*http.Cookie{formCookie},
		url.Values{"csrf_token": {extractAdminCSRF(t, resp.body)}, "passphrase": {pass}})
	if resp.status != 303 {
		t.Fatalf("sign in: %d %q", resp.status, resp.body)
	}
	b := &browser{t: t, addr: addr, cookie: cookieByName(t, resp.cookies, "__Host-lnbridge_session")}
	b.csrf = extractAdminCSRF(t, b.get("/ui/").body)
	return b
}

func (b *browser) get(path string) adminResp {
	b.t.Helper()
	return adminDo(b.t, b.addr, "GET", path, auditHost, "", auditIP, []*http.Cookie{b.cookie}, nil)
}

func (b *browser) post(path string, form url.Values) adminResp {
	b.t.Helper()
	if form == nil {
		form = url.Values{}
	}
	form.Set("csrf_token", b.csrf)
	return adminDo(b.t, b.addr, "POST", path, auditHost, auditOrigin, auditIP, []*http.Cookie{b.cookie}, form)
}

// bankCallback is the browser coming back from a bank to 8787, as it would through the ingress.
func bankCallback(t *testing.T, addr, target string) {
	t.Helper()
	resp := adminDo(t, addr, "GET", target, "bridge.example.com", "", "203.0.113.9", nil, nil)
	if resp.status != 200 || !strings.Contains(resp.body, "Bridge has the bank") {
		t.Fatalf("callback page: %d %q", resp.status, resp.body)
	}
}

// waitForBank polls the banks page until it lists the bank.
func (b *browser) waitForBank(name string) {
	b.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if body := b.get("/ui/banks").body; strings.Contains(body, "<h2>"+name+"</h2>") {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	b.t.Fatalf("%s never connected", name)
}

// filesUnder returns every regular file below the directories, by path.
func filesUnder(t *testing.T, dirs ...string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, dir := range dirs {
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return nil
			}
			if b, err := os.ReadFile(path); err == nil { //nolint:gosec // the test's own directories
				out[path] = b
			}
			return nil
		})
	}
	return out
}

func TestCallbacksLeaveNoSecretInTheLogs(t *testing.T) {
	t.Parallel()
	planted := os.Getenv("LNB_AUDIT_PLANT") == "1"
	ebf := ebfake.New()
	t.Cleanup(ebf.Close)
	ebf.AddBank(ebfake.Bank{Name: "Example Bank", Country: "LU", Accounts: []*ebfake.Account{
		{UID: "acc-1", Name: "Everyday", Currency: "EUR", IBAN: "XX0000000000000000000001"}}})
	gcf := gcfake.New(testGCSecretID, testGCSecretKey)
	t.Cleanup(gcf.Close)
	gcf.AddInstitution(&gcfake.Institution{ID: "EXAMPLE_GC_BANK", Name: "Example GC Bank", Countries: []string{"LU"},
		Accounts: []*gcfake.Account{{ID: "gc-acc-1", Name: "Savings", Currency: "EUR", IBAN: "XX0000000000000000000002"}}})
	extra := []string{lightArgon2Env, "LNB_TEST_EB_API=" + ebf.URL(), "LNB_TEST_GC_API=" + gcf.URL()}
	if planted {
		extra = append(extra, "LNB_TEST_MUTANT=log-callback-state")
	}
	env, log := startServe(t, extra...)
	pass := setupThroughTerminal(t, env)
	if status, out := gocardlessCommand(t, env, pass, testGCSecretID, testGCSecretKey); status != 0 {
		t.Fatalf("gocardless: %q", out)
	}
	admin, phone := portAddr(t, log, "8788"), portAddr(t, log, "8787")
	b := signInOverHTTP(t, admin, pass)

	// Enable Banking: the key made in the vault, its public half pasted into the fake's panel.
	pub := auditPublicKeyRE.FindString(strings.ReplaceAll(b.post("/ui/eb/key", nil).body, "&#43;", "+"))
	if err := ebf.Register("app-1", pub, "https://bridge.example.com/eb/callback"); err != nil {
		t.Fatal(err)
	}
	if body := b.post("/ui/eb/app", url.Values{"application_id": {"app-1"}}).body; !strings.Contains(body, "accepted") {
		t.Fatalf("application id: %q", body)
	}
	b.post("/ui/banks/connect", url.Values{"provider": {"enable_banking"}, "country": {"LU"}, "bank_name": {"Example Bank"}})
	ebState := ebf.Authorizations()[0].State
	ebCode, _ := ebf.Approve(ebState)
	q := url.Values{"state": {ebState}, "code": {ebCode}}.Encode()
	bankCallback(t, phone, "/eb/callback?"+q)
	bankCallback(t, phone, "/eb/callback?"+q) // the person taps again
	b.waitForBank("Example Bank")

	// GoCardless: the state in the path, and a query GoCardless adds that Bridge never reads.
	b.post("/ui/banks/connect", url.Values{"provider": {"gocardless"}, "country": {"LU"}, "institution_id": {"EXAMPLE_GC_BANK"}})
	gcState, _ := strings.CutPrefix(gcf.Redirects()[0], "https://bridge.example.com/gc/callback/")
	gcf.Link(gcState)
	bankCallback(t, phone, "/gc/callback/"+gcState+"?ref="+gcState)
	b.waitForBank("Example GC Bank")

	// A state no session holds, from a stranger: the same page, and nothing to log.
	strangerState := "STRANGER-" + strings.Repeat("Z", 34)
	bankCallback(t, phone, "/eb/callback?state="+strangerState+"&code=STRANGER-CODE")

	// Sign out, and let the vault process end so every log line is written.
	b.post("/ui/logout", nil)
	log.waitFor(t, "the vault process ended", 1)
	time.Sleep(200 * time.Millisecond)

	needles := []string{ebState, ebCode, gcState, strangerState, "STRANGER-CODE", testGCSecretID, testGCSecretKey, pass}
	files := filesUnder(t, envValue(env, "LNB_TEST_DATA"), envValue(env, "LNB_TEST_IDENTITY"), envValue(env, "LNB_TEST_CONTROL_DIR"))
	files["bridge.log"] = []byte(log.String())
	if dir := os.Getenv("LNB_AUDIT_DIR"); dir != "" {
		writeAudit(t, dir, files, needles)
	}
	if planted {
		return // the script must find what front logged
	}
	for path, b := range files {
		for _, n := range needles {
			if strings.Contains(string(b), n) {
				t.Errorf("%s holds a value Bridge must never write down", path)
			}
		}
	}
}

// writeAudit writes the files and the needles for scripts/audit-logs.sh.
func writeAudit(t *testing.T, dir string, files map[string][]byte, needles []string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "files"), 0o700); err != nil { //nolint:gosec // the audit script's own directory
		t.Fatal(err)
	}
	for path, b := range files {
		name := filepath.Join(dir, "files", strings.ReplaceAll(strings.TrimPrefix(path, "/"), "/", "_"))
		if err := os.WriteFile(name, b, 0o600); err != nil { //nolint:gosec // the audit script's own directory
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "needles"), []byte(strings.Join(needles, "\n")+"\n"), 0o600); err != nil { //nolint:gosec // the audit script's own directory
		t.Fatal(err)
	}
}
