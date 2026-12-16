package deploy

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// checkHost runs scripts/check-host.sh --config-only on a settings file and returns its exit code and
// output.
func checkHost(t *testing.T, env string) (int, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.Background(), "bash", "../scripts/check-host.sh", "--env", path, "--config-only") //nolint:gosec // the test's own temporary file
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, string(out)
	case errors.As(err, &exit):
		return exit.ExitCode(), string(out)
	}
	t.Fatal(err)
	return 0, ""
}

const (
	caddyEnv = "COMPOSE_PROFILES=caddy\nLNB_PROFILE=caddy\nLNB_PHONE_HOST=bridge.example.com\n" +
		"LNB_ADMIN_HOST=bridge-admin.example.com\n"
	cloudflareEnv = "COMPOSE_PROFILES=cloudflare\nLNB_PROFILE=cloudflare\nLNB_PHONE_HOST=bridge.example.com\n" +
		"LNB_ADMIN_HOST=bridge-admin.example.com\nTUNNEL_TOKEN=secret-tunnel-token-value\nLNB_ACCESS_CONFIRMED=1\n"
	tailscaleEnv = "COMPOSE_PROFILES=tailscale\nLNB_PROFILE=tailscale\nLNB_PHONE_HOST=bridge.example.ts.net\n" +
		"LNB_ADMIN_HOST=bridge.example.ts.net:8443\nTS_AUTHKEY=secret-auth-key-value\n"
)

// The example and one valid file per profile pass.
func TestCheckHostAccepts(t *testing.T) {
	t.Parallel()
	example, err := os.ReadFile(".env.example")
	if err != nil {
		t.Fatal(err)
	}
	for name, env := range map[string]string{
		"the example":           string(example),
		"caddy":                 caddyEnv,
		"cloudflare":            cloudflareEnv,
		"tailscale":             tailscaleEnv,
		"loopback":              caddyEnv + "COMPOSE_FILE=compose.yaml:compose.loopback.yaml\n",
		"release":               tailscaleEnv + "COMPOSE_FILE=compose.release.yaml\n",
		"release with loopback": caddyEnv + "COMPOSE_FILE=compose.release.yaml:compose.loopback.yaml\n",
		"quoted":                strings.ReplaceAll(caddyEnv, "=bridge.example.com", `="bridge.example.com"`),
		"a comment":             caddyEnv + "# LNB_PROFILE=tailscale\n",
		"a second installation": strings.ReplaceAll(tailscaleEnv, "bridge.example", "bridge-two.example") + "LNB_NAME=bridge-two\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			code, out := checkHost(t, env)
			if code != 0 || strings.Contains(out, "FAIL") {
				t.Fatalf("exit %d:\n%s", code, out)
			}
			for _, secret := range []string{"secret-tunnel-token-value", "secret-auth-key-value"} {
				if strings.Contains(out, secret) {
					t.Fatalf("printed a token:\n%s", out)
				}
			}
		})
	}
}

// Each file is refused for its own reason.
func TestCheckHostRefuses(t *testing.T) {
	t.Parallel()
	replace := func(env, old, new string) string {
		if !strings.Contains(env, old) {
			t.Fatalf("%q not in the base file", old)
		}
		return strings.Replace(env, old, new, 1)
	}
	for name, c := range map[string]struct{ env, reason string }{
		"profiles differ":          {replace(caddyEnv, "COMPOSE_PROFILES=caddy", "COMPOSE_PROFILES=cloudflare"), "COMPOSE_PROFILES must be exactly LNB_PROFILE"},
		"two profiles":             {replace(caddyEnv, "COMPOSE_PROFILES=caddy", "COMPOSE_PROFILES=caddy,tailscale"), "COMPOSE_PROFILES must be exactly LNB_PROFILE"},
		"unknown profile":          {strings.ReplaceAll(caddyEnv, "=caddy", "=nginx"), "LNB_PROFILE must be caddy, cloudflare or tailscale"},
		"phone name with a port":   {replace(caddyEnv, "=bridge.example.com", "=bridge.example.com:443"), "LNB_PHONE_HOST must be a lowercase name"},
		"phone name with a scheme": {replace(caddyEnv, "=bridge.example.com", "=https://bridge.example.com"), "LNB_PHONE_HOST must be a lowercase name"},
		"phone name in capitals":   {replace(caddyEnv, "=bridge.example.com", "=Bridge.example.com"), "LNB_PHONE_HOST must be a lowercase name"},
		"admin name with a port":   {replace(caddyEnv, "=bridge-admin.example.com", "=bridge-admin.example.com:8443"), "takes no port"},
		"one name for both":        {replace(caddyEnv, "=bridge-admin.example.com", "=bridge.example.com"), "a name of its own"},
		"names two levels apart":   {replace(cloudflareEnv, "=bridge-admin.example.com", "=admin.bridge.example.com"), "one level below the same domain"},
		"two unrelated domains": {replace(replace(cloudflareEnv, "=bridge.example.com", "=example.com"), "=bridge-admin.example.com", "=example.net"),
			"one level below your domain"},
		"no tunnel token":             {replace(cloudflareEnv, "TUNNEL_TOKEN=secret-tunnel-token-value", "TUNNEL_TOKEN="), "TUNNEL_TOKEN must hold"},
		"access neither 0 nor 1":      {replace(cloudflareEnv, "LNB_ACCESS_CONFIRMED=1", "LNB_ACCESS_CONFIRMED=yes"), "LNB_ACCESS_CONFIRMED must be 0 or 1"},
		"tailscale without 8443":      {replace(tailscaleEnv, "=bridge.example.ts.net:8443", "=bridge.example.ts.net"), "followed by :8443"},
		"tailscale another name":      {replace(tailscaleEnv, "=bridge.example.ts.net:8443", "=other.example.ts.net:8443"), "followed by :8443"},
		"tailscale outside ts.net":    {strings.ReplaceAll(tailscaleEnv, "example.ts.net", "example.com"), "tailnet name"},
		"loopback with tailscale":     {tailscaleEnv + "COMPOSE_FILE=compose.yaml:compose.loopback.yaml\n", "the SSH-tunnel port is for caddy and cloudflare"},
		"another compose file":        {caddyEnv + "COMPOSE_FILE=compose.yaml:mine.yaml\n", "COMPOSE_FILE must be"},
		"both compose files":          {caddyEnv + "COMPOSE_FILE=compose.yaml:compose.release.yaml\n", "COMPOSE_FILE must be"},
		"release loopback, tailscale": {tailscaleEnv + "COMPOSE_FILE=compose.release.yaml:compose.loopback.yaml\n", "the SSH-tunnel port is for caddy and cloudflare"},
		"loopback in .env":            {caddyEnv + "LNB_ADMIN_LOOPBACK=1\n", "remove LNB_ADMIN_LOOPBACK"},
		"sandbox neither 0 nor 1":     {caddyEnv + "LNB_GOCARDLESS_SANDBOX=yes\n", "LNB_GOCARDLESS_SANDBOX must be 0 or 1"},
		"a name in capitals":          {caddyEnv + "LNB_NAME=Bridge-Two\n", "LNB_NAME must be lowercase"},
		"a name with a dot":           {caddyEnv + "LNB_NAME=bridge.two\n", "LNB_NAME must be lowercase"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			code, out := checkHost(t, c.env)
			failed := false
			for line := range strings.Lines(out) {
				failed = failed || strings.HasPrefix(line, "FAIL ") && strings.Contains(line, c.reason)
			}
			if code != 1 || !failed {
				t.Fatalf("exit %d, want 1 with %q:\n%s", code, c.reason, out)
			}
			if strings.Contains(out, "secret-tunnel-token-value") || strings.Contains(out, "secret-auth-key-value") {
				t.Fatalf("printed a token:\n%s", out)
			}
		})
	}
}

func TestCheckHostNeedsTheFile(t *testing.T) {
	t.Parallel()
	cmd := exec.CommandContext(context.Background(), "bash", "../scripts/check-host.sh", "--env", filepath.Join(t.TempDir(), "none"), "--config-only") //nolint:gosec // a temporary path
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "no settings file") {
		t.Fatalf("%v:\n%s", err, out)
	}
}

// Cloudflare without confirmed Access passes with a warning: Bridge can't see Access.
func TestCheckHostWarnsWithoutAccess(t *testing.T) {
	t.Parallel()
	code, out := checkHost(t, strings.Replace(cloudflareEnv, "LNB_ACCESS_CONFIRMED=1\n", "", 1))
	if code != 0 || !strings.Contains(out, "WARN put Cloudflare Access in front of bridge-admin.example.com") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

// The GoCardless sandbox passes with a warning, and without it nothing is said of it.
func TestCheckHostWarnsWhileTheGoCardlessSandboxIsOn(t *testing.T) {
	t.Parallel()
	code, out := checkHost(t, caddyEnv+"LNB_GOCARDLESS_SANDBOX=1\n")
	if code != 0 || !strings.Contains(out, "WARN LNB_GOCARDLESS_SANDBOX=1 lists GoCardless's synthetic bank") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if code, out := checkHost(t, caddyEnv); code != 0 || strings.Contains(out, "SANDBOX") {
		t.Fatalf("without it, exit %d:\n%s", code, out)
	}
}
