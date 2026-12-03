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

// coreRules lists every rule the core service breaks (spec/operations.md, section 1).
func coreRules(c tree) []string {
	var bad []string
	fail := func(format string, args ...any) { bad = append(bad, fmt.Sprintf(format, args...)) }
	s := service(c, "bridge")
	if s == nil {
		return []string{"no bridge service"}
	}
	if _, ok := s["profiles"]; ok {
		fail("the core has a profile, so it would not always run")
	}
	// No Bridge image is published yet: this file builds it from source, and the release file pins it
	// by digest.
	if b := mapping(s["build"]); b["context"] != ".." || b["target"] != "runtime" {
		fail("the core must be built from the repository's runtime stage")
	}
	if s["image"] != "lnbridge:local" || s["pull_policy"] != "never" {
		fail("a source build must never pull an image of the same name")
	}
	if s["container_name"] != "bridge" {
		fail("the terminal commands run as `docker exec -it bridge …`")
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
	if want := []string{"LNB_ADMIN_HOST", "LNB_ADMIN_LOOPBACK", "LNB_PHONE_HOST", "LNB_PROFILE"}; !slices.Equal(names, want) {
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
	if bad := coreRules(load(t, "compose.yaml")); len(bad) > 0 {
		t.Fatalf("compose.yaml breaks:\n%s", strings.Join(bad, "\n"))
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
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := load(t, "compose.yaml")
			change(c)
			if len(coreRules(c)) == 0 {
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
	ref := regexp.MustCompile(`\$\{([A-Z_][A-Z0-9_]*)`)
	for _, f := range files {
		if !strings.HasPrefix(f.Name(), "compose.") || !strings.HasSuffix(f.Name(), ".yaml") || f.Name() == "compose.test.yaml" {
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
