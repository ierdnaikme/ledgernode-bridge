#!/usr/bin/env bash
# Checks the caddy profile's configuration as Caddy itself reads it: deploy/caddy/Caddyfile is
# adapted to JSON by the pinned image, and the JSON must turn the admin API off, keep no access log,
# delete the request from the default log, and offer no HTTP/3. A copy without the log filter must
# fail the same check, so the check can fail.
set -euo pipefail

cd "$(dirname "$0")/.."

caddy_image="$(sed -n 's/^ *image: \(caddy:.*\)$/\1/p' deploy/compose.yaml)"
[[ -n "${caddy_image}" ]] || { echo "test-ingress: no caddy image in deploy/compose.yaml" >&2; exit 1; }

work="$(mktemp -d "${TMPDIR:-/tmp}/lnbridge-ingress.XXXXXX")"
trap 'rm -rf "${work}"' EXIT

# adapt <Caddyfile>: prints Caddy's JSON for the file, with the example names.
adapt() {
  docker run --rm -e LNB_PHONE_HOST=bridge.example.com -e LNB_ADMIN_HOST=bridge-admin.example.com \
    -v "$1:/etc/caddy/Caddyfile:ro" "${caddy_image}" caddy adapt --config /etc/caddy/Caddyfile 2>/dev/null
}

# check: reads Caddy's JSON on standard input; exits 1 with the reasons when a rule is broken.
check() {
  python3 -c '
import json, sys
c = json.load(sys.stdin)
bad = []
if not c.get("admin", {}).get("disabled"):
    bad.append("the admin API is on")
logs = c.get("logging", {}).get("logs", {})
if set(logs) != {"default"}:
    bad.append("logs other than the default: %s" % sorted(logs))
enc = logs.get("default", {}).get("encoder", {})
if enc.get("format") != "filter" or enc.get("fields", {}).get("request", {}).get("filter") != "delete":
    bad.append("the default log keeps the request field")
servers = c.get("apps", {}).get("http", {}).get("servers", {})
for name, s in servers.items():
    if "logs" in s:
        bad.append("server %s has an access log" % name)
    if s.get("protocols") != ["h1", "h2"]:
        bad.append("server %s offers %s" % (name, s.get("protocols")))
dials = {}
for s in servers.values():
    for r in s.get("routes", []):
        hosts = [h for m in r.get("match", []) for h in m.get("host", [])]
        ups = [u["dial"] for h in r.get("handle", []) for sr in h.get("routes", []) for hh in sr.get("handle", []) for u in hh.get("upstreams", [])]
        for host in hosts:
            dials[host] = ups
if dials != {"bridge.example.com": ["bridge:8787"], "bridge-admin.example.com": ["bridge:8788"]}:
    bad.append("routes are %s" % dials)
if bad:
    print("\n".join(bad))
    sys.exit(1)
'
}

echo "Adapting deploy/caddy/Caddyfile with ${caddy_image}..."
adapt "${PWD}/deploy/caddy/Caddyfile" > "${work}/real.json"
if ! reasons="$(check < "${work}/real.json")"; then
  echo "test-ingress: the Caddyfile breaks a rule:" >&2
  echo "${reasons}" >&2
  exit 1
fi
echo "Caddyfile: ok"

# Control: the same file without its log block keeps the request in Caddy's log.
python3 - "${PWD}/deploy/caddy/Caddyfile" > "${work}/plain.Caddyfile" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
print(re.sub(r"\n\tlog default \{.*?\n\t\}\n", "\n", text, flags=re.S), end="")
PY
grep -q 'request delete' "${work}/plain.Caddyfile" && { echo "test-ingress: the control still has the filter" >&2; exit 1; }
adapt "${work}/plain.Caddyfile" > "${work}/plain.json"
if check < "${work}/plain.json" >/dev/null; then
  echo "test-ingress: the control without the filter passed the check" >&2
  exit 1
fi
echo "Control without the filter: refused"

echo "test-ingress: ok"
