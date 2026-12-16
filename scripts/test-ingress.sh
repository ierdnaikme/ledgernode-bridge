#!/usr/bin/env bash
# Checks the ingress side of deploy/ with Docker, each check with a control that must fail:
#   1. Caddy's reading of deploy/caddy/Caddyfile: admin API off, no access log, the request deleted
#      from the default log, no HTTP/3. Control: the file without its log filter.
#   2. The SSH-tunnel override: the host's 127.0.0.1:8788 reaches the sign-in page as localhost:8788,
#      and a request from the ingress with that name is refused on 8788. Control: on 8789 it isn't.
#   3. Caddy's log after bank callbacks fail (core stopped, core killed mid-answer, browser gone)
#      holds no state, code or callback path, though it logged the failures. Control: the file
#      without its log filter leaks them.
set -euo pipefail

cd "$(dirname "$0")/.."
export BUILDKIT_PROGRESS=plain COMPOSE_PROGRESS=plain

caddy_image="$(sed -n 's/^ *image: \(caddy:.*\)$/\1/p' deploy/compose.yaml)"
[[ -n "${caddy_image}" ]] || { echo "test-ingress: no caddy image in deploy/compose.yaml" >&2; exit 1; }

work="$(mktemp -d "${TMPDIR:-/tmp}/lnbridge-ingress.XXXXXX")"
project="lnbridge-ingress-$$"
compose=(docker compose -p "${project}" --env-file "${work}/test.env" -f deploy/compose.yaml
  -f deploy/compose.test-ingress.yaml -f deploy/compose.loopback.yaml)
cleanup() {
  if [[ -f "${work}/test.env" ]]; then
    "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  rm -rf "${work}"
}
trap cleanup EXIT

fail() {
  echo "test-ingress: $*" >&2
  exit 1
}

# --- 1. The Caddyfile as Caddy reads it -------------------------------------------------------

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
  fail "the Caddyfile breaks a rule:"$'\n'"${reasons}"
fi
echo "Caddyfile: ok"

# Control: the same file without its log block keeps the request in Caddy's log.
python3 -c '
import re, sys
text = open(sys.argv[1]).read()
print(re.sub(r"\n\tlog default \{.*?\n\t\}\n", "\n", text, flags=re.S), end="")
' "${PWD}/deploy/caddy/Caddyfile" > "${work}/plain.Caddyfile"
if grep -q 'request delete' "${work}/plain.Caddyfile"; then
  fail "the control still has the filter"
fi
adapt "${work}/plain.Caddyfile" > "${work}/plain.json"
if check < "${work}/plain.json" >/dev/null; then
  fail "the control without the filter passed the check"
fi
echo "Control without the filter: refused"

# --- The caddy profile, running ----------------------------------------------------------------

# The test Caddyfile is the real one with Caddy's own CA instead of a public one.
mkdir -p "${work}/caddy"
sed 's/^\tadmin off$/\tadmin off\n\tlocal_certs\n\tskip_install_trust/' deploy/caddy/Caddyfile > "${work}/caddy/Caddyfile"
grep -q $'^\tlocal_certs$' "${work}/caddy/Caddyfile" || fail "no local_certs in the test Caddyfile"
mkdir -p "${work}/caddy.test"
cp "${work}/caddy/Caddyfile" "${work}/caddy.test/Caddyfile"
# Its own settings: a .env in deploy/ must never reach a test.
printf '%s\n' COMPOSE_PROFILES=caddy LNB_PROFILE=caddy LNB_PHONE_HOST=bridge.example.com \
  LNB_ADMIN_HOST=bridge-admin.example.com "LNB_TEST_CADDY_DIR=${work}/caddy" > "${work}/test.env"

echo "Building the test image..."
"${compose[@]}" build --quiet bridge
"${compose[@]}" up -d >/dev/null 2>&1
for _ in {1..30}; do
  "${compose[@]}" exec -T bridge /usr/local/bin/lnbridge healthcheck >/dev/null 2>&1 && break
  sleep 1
done
"${compose[@]}" exec -T bridge /usr/local/bin/lnbridge healthcheck
PTY_SCRIPT=$'confirm you saved it: \t__ECHO_PASSPHRASE__' \
  python3 scripts/pty-exec.py "${compose[@]}" exec -it bridge /usr/local/bin/lnbridge setup >/dev/null

# status_of <wget arguments...>: the HTTP status a request from the Caddy container gets.
status_of() {
  # wget fails on an error status, which is the answer here.
  { "${compose[@]}" exec -T caddy wget -S -O /dev/null "$@" 2>&1 || true; } |
    sed -n 's/^ *HTTP\/1\.1 \([0-9]*\).*/\1/p' | tail -n 1
}

# --- 2. The SSH-tunnel override ----------------------------------------------------------------

# From the host, through the published port.
body="$(curl -fsS -H 'Host: localhost:8788' http://127.0.0.1:8788/ui/login)"
[[ "${body}" == *'type="password"'* ]] || fail "127.0.0.1:8788 did not reach the sign-in page"
echo "Host's 127.0.0.1:8788 as localhost:8788: sign-in page"

# From the ingress's container, which could forward any name to 8788 (Tailscale Serve does).
got="$(status_of --header 'Host: localhost:8788' --header 'X-Forwarded-For: 203.0.113.7' http://bridge:8788/ui/login)"
[[ "${got}" == 403 ]] || fail "localhost:8788 on 8788 answered ${got:-nothing}, want 403"
echo "Ingress to 8788 as localhost:8788: refused"
got="$(status_of --header 'Host: localhost:8788' http://bridge:8789/ui/login)"
[[ "${got}" == 200 ]] || fail "control: localhost:8788 on 8789 answered ${got:-nothing}, want 200"
echo "Control, the same on 8789: accepted"
got="$(status_of --header 'Host: bridge-admin.example.com' --header 'X-Forwarded-For: 203.0.113.7' http://bridge:8788/ui/login)"
[[ "${got}" == 200 ]] || fail "control: the admin name on 8788 answered ${got:-nothing}, want 200"
echo "Control, the admin name on 8788: accepted"

# --- 3. Caddy's log during failed callbacks ------------------------------------------------------

rand() { od -An -tx1 -N12 /dev/urandom | tr -d ' \n'; }

# browse <seconds> <path>: a browser on the outside network asks Caddy for the phone name's path. It
# sends an Authorization and a Cookie header holding sentinels, which no log may hold either.
browse() {
  docker run --rm --network "${project}_outside" --entrypoint curl "${caddy_image}" \
    -sk -m "$1" -o /dev/null -H "Authorization: Bearer ${bearer}" -H "Cookie: __Host-lnb=${cookie}" \
    "https://bridge.example.com$2" || true
}

wait_until_served() {
  for _ in {1..60}; do
    code="$(docker run --rm --network "${project}_outside" --entrypoint curl "${caddy_image}" \
      -sk -m 3 -o /dev/null -w '%{http_code}' https://bridge.example.com/healthz || true)"
    [[ "${code}" == 200 ]] && return 0
    sleep 1
  done
  fail "Caddy did not reach the core"
}

# fail_callbacks <Caddyfile>: runs Caddy with the file, makes three callbacks fail, and leaves
# Caddy's log in ${work}/caddy.log and the secrets in ${work}/secrets.
fail_callbacks() {
  cp "$1" "${work}/caddy/Caddyfile"
  "${compose[@]}" up -d --force-recreate caddy >/dev/null 2>&1
  wait_until_served
  local core state code gc
  core="$("${compose[@]}" ps -q bridge)"
  state="$(rand)" code="$(rand)" gc="$(rand)" bearer="$(rand)" cookie="$(rand)"
  printf '%s\n' "${state}" "${code}" "${gc}" "${bearer}" "${cookie}" /eb/callback /gc/callback > "${work}/secrets"

  # The core stopped.
  "${compose[@]}" stop bridge >/dev/null 2>&1
  browse 10 "/eb/callback?state=${state}&code=${code}"
  browse 10 "/gc/callback/${gc}?ref=${code}"
  "${compose[@]}" start bridge >/dev/null 2>&1
  wait_until_served

  # The core killed while the request waits for its answer.
  docker pause "${core}" >/dev/null
  browse 20 "/eb/callback?state=${state}&code=${code}" &
  sleep 2
  docker kill "${core}" >/dev/null
  wait
  "${compose[@]}" up -d bridge >/dev/null 2>&1
  wait_until_served

  # The browser gone before the answer.
  core="$("${compose[@]}" ps -q bridge)"
  docker pause "${core}" >/dev/null
  browse 2 "/gc/callback/${gc}?ref=${code}"
  sleep 1
  docker unpause "${core}" >/dev/null
  wait_until_served
  sleep 1
  docker logs "$("${compose[@]}" ps -q caddy)" > "${work}/caddy.log" 2>&1
}

echo "Failing callbacks through the filtered Caddyfile..."
fail_callbacks "${work}/caddy.test/Caddyfile"
errors="$(grep -c '"level":"error"' "${work}/caddy.log" || true)"
[[ "${errors}" -gt 0 ]] || fail "Caddy logged none of the failures, so the search below proves nothing"
if grep -F -f "${work}/secrets" "${work}/caddy.log" >/dev/null; then
  fail "Caddy's log holds a callback's state, code or path, or a request's credentials"
fi
if "${compose[@]}" logs bridge 2>&1 | grep -F -f "${work}/secrets" >/dev/null; then
  fail "the core's log holds a callback's state, code or path"
fi
echo "Caddy's log: ${errors} failures, no state, code, path or credentials"

echo "Control: the same without the log filter..."
python3 -c '
import re, sys
text = open(sys.argv[1]).read()
print(re.sub(r"\n\tlog default \{.*?\n\t\}\n", "\n", text, flags=re.S), end="")
' "${work}/caddy.test/Caddyfile" > "${work}/plain-test.Caddyfile"
fail_callbacks "${work}/plain-test.Caddyfile"
grep -F -f "${work}/secrets" "${work}/caddy.log" >/dev/null || fail "control: the unfiltered log leaked nothing"
echo "Control: the unfiltered log leaks them"

echo "test-ingress: ok"
