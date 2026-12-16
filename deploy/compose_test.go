// Package deploy holds the compose files an owner runs. Its tests parse them and check the rules
// of spec/operations.md, sections 1 and 5, so a change that breaks one fails here first.
package deploy

import (
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// tree is a parsed YAML mapping.
type tree = map[string]any

func load(t *testing.T, path string) tree {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // fixed paths in this directory
	if err != nil {
		t.Fatal(err)
	}
	var c tree
	if err := yaml.Unmarshal(b, &c); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return c
}

func mapping(v any) tree {
	m, _ := v.(tree)
	return m
}

func list(v any) []string {
	items, _ := v.([]any)
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, fmt.Sprint(item))
	}
	return out
}

func service(c tree, name string) tree {
	return mapping(mapping(c["services"])[name])
}

// instance is how the compose files write the installation's name: LNB_NAME, bridge when unset. It
// names the core's container, each ingress's container after it, the Tailscale node and the project,
// so a second installation on the host shares nothing with the first.
const instance = "${LNB_NAME:-bridge}"

// files are the two compose files an owner runs: compose.yaml builds the core from this checkout,
// compose.release.yaml runs the published image. Every rule holds for both.
var files = []string{"compose.yaml", "compose.release.yaml"}

// releaseImage is the published image, pinned by digest. Until the first release the digest is all
// zeros, a placeholder no registry holds.
var releaseImage = regexp.MustCompile(`^ghcr\.io/ierdnaikme/ledgernode-bridge:v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?@sha256:[0-9a-f]{64}$`)

// imageRules lists every rule the core's image breaks: compose.yaml builds it and never pulls an
// image of the same name; compose.release.yaml pulls the published one by digest and builds nothing.
func imageRules(s tree, file string) []string {
	var bad []string
	fail := func(format string, args ...any) { bad = append(bad, fmt.Sprintf(format, args...)) }
	if file == "compose.release.yaml" {
		if img, _ := s["image"].(string); !releaseImage.MatchString(img) {
			fail("the release file must pin the published image by tag and digest, not %q", img)
		}
		for _, key := range []string{"build", "pull_policy"} {
			if _, ok := s[key]; ok {
				fail("the release file must not set %s on the core", key)
			}
		}
		return bad
	}
	if b := mapping(s["build"]); b["context"] != ".." || b["target"] != "runtime" {
		fail("the core must be built from the repository's runtime stage")
	}
	if s["image"] != "lnbridge:local" || s["pull_policy"] != "never" {
		fail("a source build must never pull an image of the same name")
	}
	return bad
}

// coreRules lists every rule the core service of a file breaks (spec/operations.md, section 1).
func coreRules(c tree, file string) []string {
	var bad []string
	fail := func(format string, args ...any) { bad = append(bad, fmt.Sprintf(format, args...)) }
	s := service(c, "bridge")
	if s == nil {
		return []string{"no bridge service"}
	}
	if _, ok := s["profiles"]; ok {
		fail("the core has a profile, so it would not always run")
	}
	bad = append(bad, imageRules(s, file)...)
	if c["name"] != "ledgernode-"+instance {
		fail("the project is ledgernode-%s, so a second installation gets its own volumes and network", instance)
	}
	if s["container_name"] != instance {
		fail("the core's container is named %s, so the commands run as `docker exec -it bridge …` by default", instance)
	}
	if mapping(s["environment"])["LNB_NAME"] != instance {
		fail("the core reads LNB_NAME, so its hints name its own container")
	}
	if s["user"] != "65532:65532" {
		fail("the core runs as user 65532")
	}
	if s["read_only"] != true {
		fail("the core's root is read-only")
	}
	tmp := ""
	for _, m := range list(s["tmpfs"]) {
		if strings.HasPrefix(m, "/tmp:") {
			tmp = m
		}
	}
	for _, opt := range []string{"nosuid", "nodev", "noexec", "size=16m"} {
		if !slices.Contains(strings.Split(strings.TrimPrefix(tmp, "/tmp:"), ","), opt) {
			fail("/tmp must be a tmpfs with %s", opt)
		}
	}
	if v := list(s["volumes"]); !slices.Equal(v, []string{"data:/data", "identity:/identity"}) {
		fail("the core mounts exactly data on /data and identity on /identity, not %v", v)
	}
	for _, key := range []string{"ports", "expose", "network_mode", "privileged", "cap_add", "devices", "pid", "ipc", "extra_hosts"} {
		if _, ok := s[key]; ok {
			fail("the core must not set %s", key)
		}
	}
	if v := list(s["networks"]); !slices.Equal(v, []string{"core"}) {
		fail("the core is on the private network only, not %v", v)
	}
	if v := list(s["cap_drop"]); !slices.Equal(v, []string{"ALL"}) {
		fail("the core drops every capability")
	}
	if !slices.Contains(list(s["security_opt"]), "no-new-privileges:true") {
		fail("the core sets no-new-privileges")
	}
	if s["mem_limit"] == nil || !reflect.DeepEqual(s["mem_limit"], s["memswap_limit"]) {
		fail("the memory limit must equal the memory-plus-swap limit")
	}
	if core := mapping(mapping(s["ulimits"])["core"]); core["soft"] != 0 || core["hard"] != 0 {
		fail("core dumps must be off")
	}
	if v := list(mapping(s["healthcheck"])["test"]); !slices.Equal(v, []string{"CMD", "/usr/local/bin/lnbridge", "healthcheck"}) {
		fail("the health check must be the exec form of `lnbridge healthcheck`, not %v", v)
	}
	env := mapping(s["environment"])
	var names []string
	for k := range env {
		names = append(names, k)
	}
	slices.Sort(names)
	if want := []string{"LNB_ACCESS_CONFIRMED", "LNB_ADMIN_HOST", "LNB_ADMIN_LOOPBACK", "LNB_GOCARDLESS_SANDBOX", "LNB_NAME", "LNB_PHONE_HOST", "LNB_PROFILE"}; !slices.Equal(names, want) {
		fail("the core's environment must be exactly %v, not %v", want, names)
	}
	if env["LNB_ADMIN_LOOPBACK"] != "0" {
		fail("only the loopback override turns on port 8789")
	}
	net := mapping(mapping(c["networks"])["core"])
	if net == nil {
		fail("no private network")
	}
	if net["internal"] == true || net["external"] != nil {
		fail("the private network must be a plain bridge the core can reach the providers through")
	}
	vols := mapping(c["volumes"])
	for _, v := range []string{"data", "identity"} {
		if _, ok := vols[v]; !ok {
			fail("volume %s is not declared", v)
		}
	}
	return bad
}

func TestCoreService(t *testing.T) {
	t.Parallel()
	for _, file := range files {
		if bad := coreRules(load(t, file), file); len(bad) > 0 {
			t.Errorf("%s breaks:\n%s", file, strings.Join(bad, "\n"))
		}
	}
}

// Each change breaks one rule; the unchanged file passes (TestCoreService).
func TestCoreServiceRefuses(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(c tree){
		"a published port": func(c tree) { service(c, "bridge")["ports"] = []any{"8787:8787"} },
		"a writable root":  func(c tree) { delete(service(c, "bridge"), "read_only") },
		"swap":             func(c tree) { service(c, "bridge")["memswap_limit"] = "2g" },
		"a shell health check": func(c tree) {
			mapping(service(c, "bridge")["healthcheck"])["test"] = []any{"CMD-SHELL", "lnbridge healthcheck"}
		},
		"a profile on the core":   func(c tree) { service(c, "bridge")["profiles"] = []any{"caddy"} },
		"an internal network":     func(c tree) { mapping(mapping(c["networks"])["core"])["internal"] = true },
		"the host's network":      func(c tree) { service(c, "bridge")["network_mode"] = "host" },
		"a capability back":       func(c tree) { service(c, "bridge")["cap_add"] = []any{"NET_ADMIN"} },
		"a third volume":          func(c tree) { service(c, "bridge")["volumes"] = []any{"data:/data", "identity:/identity", "/:/host"} },
		"loopback on by default":  func(c tree) { mapping(service(c, "bridge")["environment"])["LNB_ADMIN_LOOPBACK"] = "1" },
		"an executable /tmp":      func(c tree) { service(c, "bridge")["tmpfs"] = []any{"/tmp:size=16m"} },
		"core dumps":              func(c tree) { delete(service(c, "bridge"), "ulimits") },
		"an image pulled by name": func(c tree) { delete(service(c, "bridge"), "pull_policy") },
		"a fixed container name":  func(c tree) { service(c, "bridge")["container_name"] = "bridge" },
		"a fixed project name":    func(c tree) { c["name"] = "ledgernode-bridge" },
		"no name for the hints":   func(c tree) { delete(mapping(service(c, "bridge")["environment"]), "LNB_NAME") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := load(t, "compose.yaml")
			change(c)
			if len(coreRules(c, "compose.yaml")) == 0 {
				t.Fatal("accepted")
			}
		})
	}
}

// Each change breaks the release file's image rule; the unchanged file passes (TestCoreService).
func TestReleaseCoreRefuses(t *testing.T) {
	t.Parallel()
	const pinned = "ghcr.io/ierdnaikme/ledgernode-bridge:v1.2.3@sha256:"
	digest := strings.Repeat("ab", 32)
	for name, change := range map[string]func(s tree){
		"a source build":       func(s tree) { s["build"] = tree{"context": "..", "target": "runtime"} },
		"a tag only":           func(s tree) { s["image"] = "ghcr.io/ierdnaikme/ledgernode-bridge:v1.2.3" },
		"a digest only":        func(s tree) { s["image"] = "ghcr.io/ierdnaikme/ledgernode-bridge@sha256:" + digest },
		"latest":               func(s tree) { s["image"] = "ghcr.io/ierdnaikme/ledgernode-bridge:latest@sha256:" + digest },
		"another repository":   func(s tree) { s["image"] = "ghcr.io/someone/ledgernode-bridge:v1.2.3@sha256:" + digest },
		"another registry":     func(s tree) { s["image"] = "docker.io/ierdnaikme/ledgernode-bridge:v1.2.3@sha256:" + digest },
		"a short digest":       func(s tree) { s["image"] = pinned + digest[:63] },
		"a capital digest":     func(s tree) { s["image"] = pinned + strings.ToUpper(digest) },
		"the local image":      func(s tree) { s["image"] = "lnbridge:local" },
		"never pulled":         func(s tree) { s["pull_policy"] = "never" },
		"a tag that is no tag": func(s tree) { s["image"] = "ghcr.io/ierdnaikme/ledgernode-bridge:main@sha256:" + digest },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := load(t, "compose.release.yaml")
			change(service(c, "bridge"))
			if len(coreRules(c, "compose.release.yaml")) == 0 {
				t.Fatal("accepted")
			}
		})
	}
}

// A released version, or a pre-release, pinned by a real digest passes, like the placeholder.
func TestReleaseCoreAcceptsAVersion(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"v1.2.3", "v1.2.3-rc.1"} {
		c := load(t, "compose.release.yaml")
		service(c, "bridge")["image"] = "ghcr.io/ierdnaikme/ledgernode-bridge:" + version + "@sha256:" + strings.Repeat("ab", 32)
		if bad := coreRules(c, "compose.release.yaml"); len(bad) > 0 {
			t.Errorf("%s refused: %v", version, bad)
		}
	}
}

// releaseDiffers lists what the release file changes besides the core's image: nothing may differ,
// so the release file can't drift from the source file the end-to-end tests run.
func releaseDiffers(source, release tree) []string {
	for _, c := range []tree{source, release} {
		s := service(c, "bridge")
		for _, key := range []string{"build", "image", "pull_policy"} {
			delete(s, key)
		}
	}
	var bad []string
	for _, key := range []string{"name", "services", "networks", "volumes"} {
		if !reflect.DeepEqual(source[key], release[key]) {
			bad = append(bad, "the release file's "+key+" differ from compose.yaml's")
		}
	}
	for key := range release {
		if _, ok := source[key]; !ok {
			bad = append(bad, "the release file adds "+key)
		}
	}
	for key := range source {
		if _, ok := release[key]; !ok {
			bad = append(bad, "the release file drops "+key)
		}
	}
	return bad
}

func TestReleaseMatchesSource(t *testing.T) {
	t.Parallel()
	if bad := releaseDiffers(load(t, "compose.yaml"), load(t, "compose.release.yaml")); len(bad) > 0 {
		t.Fatalf("compose.release.yaml differs from compose.yaml beyond the core's image:\n%s", strings.Join(bad, "\n"))
	}
}

func TestReleaseMatchesSourceRefuses(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(c tree){
		"another memory limit": func(c tree) { service(c, "bridge")["mem_limit"] = "2g" },
		"another variable": func(c tree) {
			mapping(service(c, "bridge")["environment"])["LNB_TEST_SCENARIO"] = "small"
		},
		"another ingress image": func(c tree) {
			service(c, "caddy")["image"] = "caddy:2.10.0@sha256:" + strings.Repeat("0", 64)
		},
		"another project name": func(c tree) { c["name"] = "bridge" },
		"a dropped volume":     func(c tree) { delete(mapping(c["volumes"]), "caddy-config") },
		"a fourth service":     func(c tree) { mapping(c["services"])["watchtower"] = tree{"image": "x"} },
		"a top-level setting":  func(c tree) { c["x-extra"] = tree{} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			release := load(t, "compose.release.yaml")
			change(release)
			if len(releaseDiffers(load(t, "compose.yaml"), release)) == 0 {
				t.Fatal("accepted")
			}
		})
	}
}

// Every variable the compose files read is in .env.example, and the example names nothing else.
func TestEnvExampleListsEveryVariable(t *testing.T) {
	t.Parallel()
	used := map[string]bool{"COMPOSE_PROFILES": true}
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	// $${NAME} is the container's own variable, which compose passes through as ${NAME}.
	ref := regexp.MustCompile(`(?:^|[^$])\$\{([A-Z_][A-Z0-9_]*)`)
	for _, f := range files {
		if !strings.HasPrefix(f.Name(), "compose.") || !strings.HasSuffix(f.Name(), ".yaml") || strings.HasPrefix(f.Name(), "compose.test") {
			continue
		}
		b, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range ref.FindAllStringSubmatch(string(b), -1) {
			if m[1] != "TS_CERT_DOMAIN" {
				used[m[1]] = true
			}
		}
	}
	b, err := os.ReadFile(".env.example")
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for line := range strings.Lines(string(b)) {
		line = strings.TrimPrefix(strings.TrimSpace(line), "# ")
		if name, _, ok := strings.Cut(line, "="); ok && regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`).MatchString(name) {
			listed[name] = true
		}
	}
	for name := range used {
		if !listed[name] {
			t.Errorf(".env.example does not list %s", name)
		}
	}
	for name := range listed {
		if !used[name] && name != "COMPOSE_FILE" {
			t.Errorf(".env.example lists %s, which no compose file reads", name)
		}
	}
}

// profiles maps each ingress profile to its service.
var profiles = map[string]string{"tailscale": "tailscale", "cloudflare": "cloudflared", "caddy": "caddy"}

var digest = regexp.MustCompile(`^[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$`)

// ingressRules lists every rule an ingress service breaks: one profile each, pinned by digest, on the
// private network only, hardened like the core. Only Caddy publishes ports.
func ingressRules(c tree, profile string) []string {
	var bad []string
	fail := func(format string, args ...any) { bad = append(bad, fmt.Sprintf(format, args...)) }
	name := profiles[profile]
	s := service(c, name)
	if s == nil {
		return []string{"no " + name + " service"}
	}
	if v := list(s["profiles"]); !slices.Equal(v, []string{profile}) {
		fail("%s must run only in the %s profile, not %v", name, profile, v)
	}
	if img, _ := s["image"].(string); !digest.MatchString(img) {
		fail("%s's image must be pinned by digest, not %q", name, img)
	}
	if _, ok := s["build"]; ok {
		fail("%s must not be built here", name)
	}
	if want := instance + "-" + name; s["container_name"] != want {
		fail("%s's container is named %s, after the core's", name, want)
	}
	if v := list(s["networks"]); !slices.Equal(v, []string{"core"}) {
		fail("%s is on the private network only, not %v", name, v)
	}
	for _, key := range []string{"network_mode", "privileged", "devices", "pid", "ipc", "hostname"} {
		if _, ok := s[key]; ok {
			fail("%s must not set %s", name, key)
		}
	}
	// Caddy's binary holds NET_BIND_SERVICE as a file capability and won't start without it.
	if add, ok := s["cap_add"]; ok && (profile != "caddy" || !slices.Equal(list(add), []string{"NET_BIND_SERVICE"})) {
		fail("%s must not add capabilities %v", name, list(add))
	}
	if s["read_only"] != true {
		fail("%s's root is read-only", name)
	}
	if v := list(s["cap_drop"]); !slices.Equal(v, []string{"ALL"}) {
		fail("%s drops every capability", name)
	}
	if !slices.Contains(list(s["security_opt"]), "no-new-privileges:true") {
		fail("%s sets no-new-privileges", name)
	}
	if _, ok := s["ports"]; ok && profile != "caddy" {
		fail("%s must not publish a port", name)
	}
	// The ingress carries passphrases, cookies, callback codes and device tokens in plaintext.
	if s["mem_limit"] == nil || !reflect.DeepEqual(s["mem_limit"], s["memswap_limit"]) {
		fail("%s's memory limit must equal its memory-plus-swap limit", name)
	}
	if core := mapping(mapping(s["ulimits"])["core"]); core["soft"] != 0 || core["hard"] != 0 {
		fail("%s's core dumps must be off", name)
	}
	for _, m := range list(s["tmpfs"]) {
		_, opts, _ := strings.Cut(m, ":")
		for _, opt := range []string{"nosuid", "nodev", "noexec"} {
			if !slices.Contains(strings.Split(opts, ","), opt) {
				fail("%s's tmpfs %s must have %s", name, m, opt)
			}
		}
	}
	return bad
}

// Every service but the core belongs to exactly one known profile, so one profile runs one ingress.
func TestOneIngressPerProfile(t *testing.T) {
	t.Parallel()
	for _, file := range files {
		c := load(t, file)
		seen := map[string]string{}
		for name := range mapping(c["services"]) {
			if name == "bridge" {
				continue
			}
			p := list(service(c, name)["profiles"])
			if len(p) != 1 || profiles[p[0]] != name {
				t.Errorf("%s: service %s has profiles %v", file, name, p)
				continue
			}
			if other, ok := seen[p[0]]; ok {
				t.Errorf("%s: profile %s runs both %s and %s", file, p[0], other, name)
			}
			seen[p[0]] = name
		}
	}
}

// serveScript is the tailscale service's entrypoint script: it writes the Serve configuration from
// the compose file into the /config tmpfs, then runs the image's own program.
const serveScript = "umask 077\n" +
	"printf '%s\\n' \"$${LNB_TAILSCALE_SERVE_CONFIG}\" > \"$${TS_SERVE_CONFIG}\"\n" +
	"exec /usr/local/bin/containerboot\n"

// serveConfig parses the Serve configuration the tailscale service carries, as Tailscale reads it
// once compose has turned each $$ into $.
func serveConfig(t *testing.T, c tree) tree {
	t.Helper()
	raw, _ := mapping(service(c, "tailscale")["environment"])["LNB_TAILSCALE_SERVE_CONFIG"].(string)
	var serve tree
	if err := yaml.Unmarshal([]byte(strings.ReplaceAll(raw, "$$", "$")), &serve); err != nil { // JSON is YAML
		t.Fatalf("the Serve configuration: %v", err)
	}
	return serve
}

// tailscaleRules lists every rule the tailscale profile breaks.
func tailscaleRules(c, serve tree) []string {
	bad := ingressRules(c, "tailscale")
	fail := func(format string, args ...any) { bad = append(bad, fmt.Sprintf(format, args...)) }
	s := service(c, "tailscale")
	env := mapping(s["environment"])
	// The configuration travels in the compose file, so the file runs from any directory: a folder
	// mounted from beside it would be created empty where it is missing, and Serve would answer nothing.
	raw, _ := env["LNB_TAILSCALE_SERVE_CONFIG"].(string)
	if raw == "" || env["TS_SERVE_CONFIG"] != "/config/serve.json" ||
		!slices.Equal(list(s["entrypoint"]), []string{"/bin/sh", "-eu", "-c", serveScript}) {
		fail("the entrypoint writes Serve's configuration from the compose file to /config/serve.json")
	}
	if strings.Count(raw, "${") != strings.Count(raw, "$${") {
		fail("Serve's configuration must write $${TS_CERT_DOMAIN}, or compose fills it in with nothing")
	}
	if !slices.ContainsFunc(list(s["tmpfs"]), func(m string) bool { return strings.HasPrefix(m, "/config:") }) {
		fail("/config is a tmpfs")
	}
	if v := list(s["volumes"]); !slices.Equal(v, []string{"tailscale-state:/var/lib/tailscale"}) {
		fail("Tailscale mounts only its state volume, nothing from the host, not %v", v)
	}
	if env["TS_HOSTNAME"] != instance {
		fail("the node is named %s, so the phone name is bridge.<tailnet>.ts.net by default", instance)
	}
	if env["TS_USERSPACE"] != "true" {
		fail("Tailscale runs in userspace, without NET_ADMIN")
	}
	for k := range env {
		if strings.Contains(k, "FUNNEL") || k == "TS_DEST_IP" || k == "TS_ROUTES" {
			fail("Tailscale must not set %s", k)
		}
	}
	const phone, admin = "${TS_CERT_DOMAIN}:443", "${TS_CERT_DOMAIN}:8443"
	tcp := mapping(serve["TCP"])
	if len(tcp) != 2 || mapping(tcp["443"])["HTTPS"] != true || mapping(tcp["8443"])["HTTPS"] != true {
		fail("Serve listens with https on 443 and 8443 only")
	}
	web := mapping(serve["Web"])
	proxy := func(host string) any {
		h := mapping(mapping(web[host])["Handlers"])
		if len(h) != 1 {
			return nil
		}
		return mapping(h["/"])["Proxy"]
	}
	if len(web) != 2 || proxy(phone) != "http://bridge:8787" || proxy(admin) != "http://bridge:8788" {
		fail("443 goes to the phone API on 8787 and 8443 to the admin page on 8788, nothing else")
	}
	funnel := mapping(serve["AllowFunnel"])
	if f, ok := funnel[phone]; !ok || f != false {
		fail("Funnel must be off on 443")
	}
	if f, ok := funnel[admin]; !ok || f != false {
		fail("Funnel must be off on 8443")
	}
	for host, f := range funnel {
		if f != false {
			fail("Funnel is on for %s", host)
		}
	}
	return bad
}

func TestTailscaleProfile(t *testing.T) {
	t.Parallel()
	for _, file := range files {
		c := load(t, file)
		if bad := tailscaleRules(c, serveConfig(t, c)); len(bad) > 0 {
			t.Errorf("%s: the tailscale profile breaks:\n%s", file, strings.Join(bad, "\n"))
		}
	}
}

func TestTailscaleProfileRefuses(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(c, serve tree){
		"Funnel on":       func(_, s tree) { mapping(s["AllowFunnel"])["${TS_CERT_DOMAIN}:443"] = true },
		"Funnel unstated": func(_, s tree) { delete(mapping(s["AllowFunnel"]), "${TS_CERT_DOMAIN}:8443") },
		"the admin on 443": func(_, s tree) {
			mapping(mapping(mapping(mapping(s["Web"])["${TS_CERT_DOMAIN}:443"])["Handlers"])["/"])["Proxy"] = "http://bridge:8788"
		},
		"the loopback port": func(_, s tree) {
			mapping(mapping(mapping(mapping(s["Web"])["${TS_CERT_DOMAIN}:8443"])["Handlers"])["/"])["Proxy"] = "http://bridge:8789"
		},
		"a third port":         func(_, s tree) { mapping(s["TCP"])["80"] = tree{"HTTP": true} },
		"a host port":          func(c, _ tree) { service(c, "tailscale")["ports"] = []any{"443:443"} },
		"an image by tag only": func(c, _ tree) { service(c, "tailscale")["image"] = "tailscale/tailscale:v1.104.2" },
		"the hostname bridge":  func(c, _ tree) { service(c, "tailscale")["hostname"] = "bridge" },
		"a fixed node name": func(c, _ tree) {
			mapping(service(c, "tailscale")["environment"])["TS_HOSTNAME"] = "bridge"
		},
		"a fixed container name": func(c, _ tree) { service(c, "tailscale")["container_name"] = "bridge-tailscale" },
		"an executable tmpfs": func(c, _ tree) {
			service(c, "tailscale")["tmpfs"] = []any{"/tmp:size=16m,mode=1777", "/var/run/tailscale:rw,nosuid,nodev,noexec,size=16m,mode=0755"}
		},
		"a second profile":     func(c, _ tree) { service(c, "tailscale")["profiles"] = []any{"tailscale", "caddy"} },
		"the core's namespace": func(c, _ tree) { service(c, "tailscale")["network_mode"] = "service:bridge" },
		"a folder from the host": func(c, _ tree) {
			service(c, "tailscale")["volumes"] = []any{"tailscale-state:/var/lib/tailscale", "./tailscale:/config:ro"}
		},
		"the image's entrypoint": func(c, _ tree) { delete(service(c, "tailscale"), "entrypoint") },
		"another script": func(c, _ tree) {
			service(c, "tailscale")["entrypoint"] = []any{"/bin/sh", "-eu", "-c", "exec /usr/local/bin/containerboot\n"}
		},
		"no configuration": func(c, _ tree) {
			delete(mapping(service(c, "tailscale")["environment"]), "LNB_TAILSCALE_SERVE_CONFIG")
		},
		"an unescaped domain": func(c, _ tree) {
			env := mapping(service(c, "tailscale")["environment"])
			env["LNB_TAILSCALE_SERVE_CONFIG"] = strings.ReplaceAll(env["LNB_TAILSCALE_SERVE_CONFIG"].(string), "$${", "${")
		},
		"/config on the root": func(c, _ tree) {
			service(c, "tailscale")["tmpfs"] = []any{"/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777", "/var/run/tailscale:rw,nosuid,nodev,noexec,size=16m,mode=0755"}
		},
		"kernel networking":     func(c, _ tree) { mapping(service(c, "tailscale")["environment"])["TS_USERSPACE"] = "false" },
		"a writable root":       func(c, _ tree) { delete(service(c, "tailscale"), "read_only") },
		"Funnel by environment": func(c, _ tree) { mapping(service(c, "tailscale")["environment"])["TS_FUNNEL"] = "true" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := load(t, "compose.yaml")
			s := serveConfig(t, c)
			change(c, s)
			if len(tailscaleRules(c, s)) == 0 {
				t.Fatal("accepted")
			}
		})
	}
}

// cloudflaredRules lists every rule the cloudflare profile breaks (spec/operations.md, section 5).
func cloudflaredRules(c tree) []string {
	bad := ingressRules(c, "cloudflare")
	fail := func(format string, args ...any) { bad = append(bad, fmt.Sprintf(format, args...)) }
	s := service(c, "cloudflared")
	if v := list(s["command"]); !slices.Equal(v, []string{"tunnel", "--no-autoupdate", "--loglevel", "fatal", "run"}) {
		fail("cloudflared must run `tunnel --no-autoupdate --loglevel fatal run`, not %v", v)
	}
	if _, ok := s["entrypoint"]; ok {
		fail("cloudflared must keep its image's entrypoint")
	}
	env := mapping(s["environment"])
	if len(env) != 1 || env["TUNNEL_TOKEN"] != "${TUNNEL_TOKEN:-}" {
		fail("cloudflared takes only TUNNEL_TOKEN, from .env: a log level set here would beat the flag's")
	}
	if _, ok := s["volumes"]; ok {
		fail("cloudflared needs no volume: the token is its whole configuration")
	}
	return bad
}

func TestCloudflareProfile(t *testing.T) {
	t.Parallel()
	for _, file := range files {
		if bad := cloudflaredRules(load(t, file)); len(bad) > 0 {
			t.Errorf("%s: the cloudflare profile breaks:\n%s", file, strings.Join(bad, "\n"))
		}
	}
}

func TestCloudflareProfileRefuses(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(c tree){
		"the default log level": func(c tree) { service(c, "cloudflared")["command"] = []any{"tunnel", "--no-autoupdate", "run"} },
		"another log level": func(c tree) {
			service(c, "cloudflared")["command"] = []any{"tunnel", "--no-autoupdate", "--loglevel", "info", "run"}
		},
		"a log level by env":   func(c tree) { mapping(service(c, "cloudflared")["environment"])["TUNNEL_LOGLEVEL"] = "info" },
		"updates on":           func(c tree) { service(c, "cloudflared")["command"] = []any{"tunnel", "--loglevel", "fatal", "run"} },
		"a token in the file":  func(c tree) { mapping(service(c, "cloudflared")["environment"])["TUNNEL_TOKEN"] = "abc" },
		"a host port":          func(c tree) { service(c, "cloudflared")["ports"] = []any{"8080:8080"} },
		"an image by tag only": func(c tree) { service(c, "cloudflared")["image"] = "cloudflare/cloudflared:latest" },
		"no profile":           func(c tree) { delete(service(c, "cloudflared"), "profiles") },
		"a writable root":      func(c tree) { service(c, "cloudflared")["read_only"] = false },
		"swap":                 func(c tree) { service(c, "cloudflared")["memswap_limit"] = "1g" },
		"core dumps":           func(c tree) { delete(service(c, "cloudflared"), "ulimits") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := load(t, "compose.yaml")
			change(c)
			if len(cloudflaredRules(c)) == 0 {
				t.Fatal("accepted")
			}
		})
	}
}

// caddyRules lists every rule the caddy profile's service breaks. The Caddyfile itself is adapted
// and checked by scripts/test-ingress.sh, which needs Docker.
func caddyRules(c tree, caddyfile string) []string {
	bad := ingressRules(c, "caddy")
	fail := func(format string, args ...any) { bad = append(bad, fmt.Sprintf(format, args...)) }
	s := service(c, "caddy")
	if v := list(s["ports"]); !slices.Equal(v, []string{"80:80", "443:443"}) {
		fail("Caddy publishes TCP 80 and 443 only, so no HTTP/3, not %v", v)
	}
	if !slices.Contains(list(s["volumes"]), "./caddy:/etc/caddy:ro") {
		fail("the Caddyfile must be mounted read-only as a directory")
	}
	env := mapping(s["environment"])
	if len(env) != 2 || env["LNB_PHONE_HOST"] == nil || env["LNB_ADMIN_HOST"] == nil {
		fail("Caddy takes the two names and nothing else")
	}
	for _, want := range []string{"admin off", "protocols h1 h2", "request delete", "{$LNB_PHONE_HOST} {\n\treverse_proxy bridge:8787\n}",
		"{$LNB_ADMIN_HOST} {\n\treverse_proxy bridge:8788\n}"} {
		if !strings.Contains(caddyfile, want) {
			fail("the Caddyfile lacks %q", want)
		}
	}
	// Only the global options block, a bare "{" at the top, may hold "log default": there it sets the
	// error log's filter. A "log" anywhere else is an access log, however it is indented.
	depth, global := 0, false
	for _, line := range strings.Split(caddyfile, "\n") {
		if f := strings.Fields(line); len(f) > 0 && (f[0] == "debug" ||
			f[0] == "log" && (!global || depth != 1 || len(f) < 2 || f[1] != "default")) {
			fail("the Caddyfile must have no access log and no debug: %q", line)
		}
		if depth == 0 && strings.TrimSpace(line) == "{" {
			global = true
		}
		depth += strings.Count(line, "{") - strings.Count(line, "}")
		if depth == 0 {
			global = false
		}
		if strings.Contains(line, "8789") {
			fail("the ingress never forwards to 8789")
		}
	}
	return bad
}

func readText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // fixed paths in this directory
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCaddyProfile(t *testing.T) {
	t.Parallel()
	for _, file := range files {
		if bad := caddyRules(load(t, file), readText(t, "caddy/Caddyfile")); len(bad) > 0 {
			t.Errorf("%s: the caddy profile breaks:\n%s", file, strings.Join(bad, "\n"))
		}
	}
}

func TestCaddyProfileRefuses(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(c tree, file string) string{
		"HTTP/3": func(c tree, f string) string {
			service(c, "caddy")["ports"] = []any{"80:80", "443:443", "443:443/udp"}
			return f
		},
		"another capability": func(c tree, f string) string {
			service(c, "caddy")["cap_add"] = []any{"NET_BIND_SERVICE", "NET_RAW"}
			return f
		},
		"no filter": func(_ tree, f string) string { return strings.Replace(f, "request delete", "", 1) },
		"an access log": func(_ tree, f string) string {
			return strings.Replace(f, "\treverse_proxy bridge:8787\n", "\treverse_proxy bridge:8787\n\tlog\n", 1)
		},
		"an access log indented with spaces": func(_ tree, f string) string {
			return strings.Replace(f, "\treverse_proxy bridge:8787\n", "\treverse_proxy bridge:8787\n    log\n", 1)
		},
		"an access log named default": func(_ tree, f string) string {
			return strings.Replace(f, "\treverse_proxy bridge:8788\n", "\treverse_proxy bridge:8788\n\tlog default\n", 1)
		},
		"debug":             func(_ tree, f string) string { return strings.Replace(f, "\tadmin off\n", "\tadmin off\n\tdebug\n", 1) },
		"the admin API":     func(_ tree, f string) string { return strings.Replace(f, "\tadmin off\n", "", 1) },
		"the loopback port": func(_ tree, f string) string { return strings.Replace(f, "bridge:8788", "bridge:8789", 1) },
		"an image by tag":   func(c tree, f string) string { service(c, "caddy")["image"] = "caddy:2"; return f },
		"core dumps": func(c tree, f string) string {
			mapping(mapping(service(c, "caddy")["ulimits"])["core"])["hard"] = 1
			return f
		},
		"a file mount": func(c tree, f string) string {
			service(c, "caddy")["volumes"] = []any{"./caddy/Caddyfile:/etc/caddy/Caddyfile:ro"}
			return f
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := load(t, "compose.yaml")
			f := change(c, readText(t, "caddy/Caddyfile"))
			if len(caddyRules(c, f)) == 0 {
				t.Fatal("accepted")
			}
		})
	}
}

// loopbackRules lists every rule the SSH-tunnel override breaks: it only turns 8789 on and
// publishes it on the host's loopback as 8788.
func loopbackRules(c tree) []string {
	var bad []string
	fail := func(format string, args ...any) { bad = append(bad, fmt.Sprintf(format, args...)) }
	if len(c) != 1 || len(mapping(c["services"])) != 1 {
		fail("the override changes the core and nothing else")
	}
	s := service(c, "bridge")
	if len(s) != 2 {
		fail("the override sets the environment and the port, nothing else")
	}
	if env := mapping(s["environment"]); len(env) != 1 || env["LNB_ADMIN_LOOPBACK"] != "1" {
		fail("the override sets LNB_ADMIN_LOOPBACK=1 and nothing else")
	}
	if v := list(s["ports"]); !slices.Equal(v, []string{"127.0.0.1:8788:8789"}) {
		fail("the override publishes 8789 as 127.0.0.1:8788 only, not %v", v)
	}
	return bad
}

func TestLoopbackOverride(t *testing.T) {
	t.Parallel()
	if bad := loopbackRules(load(t, "compose.loopback.yaml")); len(bad) > 0 {
		t.Fatalf("compose.loopback.yaml breaks:\n%s", strings.Join(bad, "\n"))
	}
}

func TestLoopbackOverrideRefuses(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(c tree){
		"every address":      func(c tree) { service(c, "bridge")["ports"] = []any{"8788:8789"} },
		"the ingress's port": func(c tree) { service(c, "bridge")["ports"] = []any{"127.0.0.1:8788:8788"} },
		"the phone port":     func(c tree) { service(c, "bridge")["ports"] = []any{"127.0.0.1:8788:8789", "127.0.0.1:8787:8787"} },
		"no listener":        func(c tree) { mapping(service(c, "bridge")["environment"])["LNB_ADMIN_LOOPBACK"] = "0" },
		"another service":    func(c tree) { mapping(c["services"])["caddy"] = tree{"ports": []any{"8080:80"}} },
		"another setting":    func(c tree) { service(c, "bridge")["network_mode"] = "host" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := load(t, "compose.loopback.yaml")
			change(c)
			if len(loopbackRules(c)) == 0 {
				t.Fatal("accepted")
			}
		})
	}
}
