package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
	"github.com/ierdnaikme/ledgernode-bridge/internal/version"
)

const (
	asProgramEnv = "LNB_TEST_AS_LNBRIDGE" // the test binary runs as lnbridge
	versionEnv   = "LNB_TEST_AS_VERSION"  // and claims this version
)

func TestMain(m *testing.M) {
	if os.Getenv(asProgramEnv) == "1" {
		if v := os.Getenv(versionEnv); v != "" {
			version.Bridge = v
		}
		os.Exit(run(os.Args[1:], os.Stderr))
	}
	os.Exit(m.Run())
}

func self(t *testing.T) (string, []string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe, append(os.Environ(), asProgramEnv+"=1")
}

func TestCheckVault(t *testing.T) {
	t.Parallel()
	exe, env := self(t)
	if err := checkVault(exe, env); err != nil {
		t.Fatalf("a vault process of the same build: %v", err)
	}
	err := checkVault(exe, append(env, versionEnv+"=9.9.9-other"))
	if err == nil || !strings.Contains(err.Error(), "9.9.9-other") {
		t.Fatalf("a vault process of another build: %v", err)
	}
}

func TestVaultAnswersUnknownMessage(t *testing.T) {
	t.Parallel()
	exe, env := self(t)
	c, err := link.Start(exe, []string{"vault"}, env)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Kill(); _ = c.Wait() }()
	if err := c.Send(link.Message{Kind: "no-such-thing", ID: 4}); err != nil {
		t.Fatal(err)
	}
	m, err := c.Receive()
	if err != nil || m.Kind != vaultproc.KindError || m.ID != 4 {
		t.Fatalf("got %+v, %v", m, err)
	}
	// With nothing to do, the process asks to end (more than once: it asks again after each answer).
	// Control: until front lets it go, the same process still answers what it knows.
	if err := c.Send(link.Message{Kind: vaultproc.KindHello, ID: 5}); err != nil {
		t.Fatal(err)
	}
	m, err = c.Receive()
	for err == nil && m.Kind == vaultproc.KindEnding {
		m, err = c.Receive()
	}
	if err != nil || m.Kind != vaultproc.KindHello || m.ID != 5 || string(m.Body) != version.Bridge {
		t.Fatalf("got %+v, %v", m, err)
	}
}

// Run by hand, without a link from front, the vault process refuses to start.
func TestVaultRefusesWithoutLink(t *testing.T) {
	t.Parallel()
	exe, env := self(t)
	plain, err := os.CreateTemp(t.TempDir(), "not-a-socket")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = plain.Close() }()
	for name, extra := range map[string][]*os.File{"no descriptor 3": nil, "a file at 3": {plain}} {
		cmd := exec.CommandContext(t.Context(), exe, "vault") //nolint:gosec // the test binary itself
		cmd.Env = env
		cmd.ExtraFiles = extra
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		err := cmd.Run()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(stderr.String(), "started by lnbridge serve") {
			t.Fatalf("%s: %v, %q", name, err, stderr.String())
		}
	}
}

func TestUsage(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{nil, {"nonsense"}} {
		var out bytes.Buffer
		if code := run(args, &out); code != 2 || !strings.Contains(out.String(), "usage") {
			t.Fatalf("%v: code %d, %q", args, code, out.String())
		}
	}
}

// serveSettings are valid settings for `lnbridge serve` in a test.
func serveSettings() []string {
	return []string{"LNB_PROFILE=caddy", "LNB_PHONE_HOST=bridge.example.com", "LNB_ADMIN_HOST=bridge-admin.example.com"}
}

// Front refuses to start on an invalid setting, and says which.
func TestServeRefusesInvalidSettings(t *testing.T) {
	t.Parallel()
	exe, env := self(t)
	for _, bad := range [][]string{
		{"LNB_PROFILE=nginx", "LNB_PHONE_HOST=bridge.example.com", "LNB_ADMIN_HOST=bridge-admin.example.com"},
		{"LNB_PROFILE=caddy", "LNB_PHONE_HOST=bridge.example.com:443", "LNB_ADMIN_HOST=bridge-admin.example.com"},
		{"LNB_PROFILE=caddy", "LNB_PHONE_HOST=bridge.example.com", "LNB_ADMIN_HOST=bridge-admin.example.com", "LNB_ADMIN_LOOPBACK=true"},
		{"LNB_PHONE_HOST=bridge.example.com", "LNB_ADMIN_HOST=bridge-admin.example.com"},
	} {
		cmd := exec.CommandContext(t.Context(), exe, "serve") //nolint:gosec // the test binary itself
		cmd.Env = append(append([]string{}, env...), bad...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		err := cmd.Run()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(stderr.String(), "LNB_") || strings.Contains(stderr.String(), "ready") {
			t.Fatalf("%v: %v, %q", bad, err, stderr.String())
		}
	}
}
