#!/usr/bin/env bash
# Runs a profile end to end with a real ingress, the fake bank and the Go fake phone, on a machine
# that reaches the phone name as a phone would (for tailscale: with Tailscale connected). It uses a
# project of its own, so a real installation on the same host is never touched.
#
#   scripts/owner-run.sh up [--env FILE]       build the test images and start the profile in FILE
#   scripts/owner-run.sh exec <command...>     run an lnbridge command, such as setup or pair
#   scripts/owner-run.sh pair '<text>'         pair the fake phone with the text under the QR
#   scripts/owner-run.sh sync                  sync and import with the fake phone
#   scripts/owner-run.sh callbacks [--control] make bank callbacks fail through the ingress, then
#                                              search the logs for their state, code and path
#   scripts/owner-run.sh down                  stop and delete the run's containers and volumes
#
# FILE defaults to deploy/.env.owner-run. It is a settings file like deploy/.env, and Git ignores
# it. Phone state, logs and results go in .owner-run/, which Git ignores too; the results never hold
# a name or a token.
set -euo pipefail

cd "$(dirname "$0")/.."
root="${PWD}"
work="${root}/.owner-run"
project="lnbridge-owner-run"
mkdir -p "${work}"
chmod 0700 "${work}"

fail() {
  echo "owner-run: $*" >&2
  exit 1
}

# The settings file is remembered from `up`, so the other steps need no flag.
env_file="${root}/deploy/.env.owner-run"
[[ -f "${work}/env-file" ]] && env_file="$(cat "${work}/env-file")"

# setting NAME: the value the settings file gives NAME, read as scripts/check-host.sh and Compose
# read it: an "export" before the name is ignored, the last assignment wins, quotes are removed, and
# an unquoted value ends at " #".
setting() {
  awk -v name="$1" '
    {
      line = $0
      sub(/^[[:space:]]*(export[[:space:]]+)?/, "", line)
      if (index(line, name "=") != 1) next
      value = substr(line, length(name) + 2)
      first = substr(value, 1, 1)
      if (first == "\"" || first == "\047") {
        rest = substr(value, 2)
        end = index(rest, first)
        value = end ? substr(rest, 1, end - 1) : rest
      } else {
        sub(/[[:space:]]+#.*$/, "", value)
        sub(/[[:space:]]+$/, "", value)
      }
      found = value
    }
    END { printf "%s", found }
  ' "${env_file}"
}

compose() {
  docker compose -p "${project}" --project-directory "${root}/deploy" --env-file "${env_file}" \
    -f "${root}/deploy/compose.yaml" -f "${root}/deploy/compose.test-owner.yaml" "$@"
}

ingress_service() {
  case "$(setting LNB_PROFILE)" in
    caddy) echo caddy ;;
    cloudflare) echo cloudflared ;;
    tailscale) echo tailscale ;;
    *) fail "LNB_PROFILE in ${env_file} must be caddy, cloudflare or tailscale" ;;
  esac
}

result() {
  echo "$1" | tee -a "${work}/results.txt"
}

wait_healthy() {
  for _ in {1..60}; do
    compose exec -T bridge /usr/local/bin/lnbridge healthcheck >/dev/null 2>&1 && return 0
    sleep 1
  done
  fail "the core did not become healthy"
}

phone() {
  local host
  host="$(setting LNB_PHONE_HOST)"
  "${work}/fakephone" --state "${work}/phone.json" --bridge "https://${host}" --host "${host}" "$@"
}

rand() { od -An -tx1 -N12 /dev/urandom | tr -d ' \n'; }

# browse <seconds> <path>: this machine asks the phone name for a path through the real ingress.
browse() {
  curl -s -m "$1" -o /dev/null "https://$(setting LNB_PHONE_HOST)$2" || true
}

case "${1:-}" in
  up)
    shift
    if [[ "${1:-}" == --env ]]; then
      [[ -n "${2:-}" ]] || fail "usage: scripts/owner-run.sh up [--env FILE]"
      [[ -f "$2" ]] || fail "no settings file at $2"
      env_file="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
    fi
    [[ -f "${env_file}" ]] || fail "no settings file at ${env_file}: copy deploy/.env.example there and fill it in"
    echo "${env_file}" > "${work}/env-file"
    scripts/check-host.sh --env "${env_file}" --config-only
    command -v go >/dev/null || fail "the fake phone is built with Go; install the version in go.mod"
    CGO_ENABLED=0 go build -trimpath -o "${work}/fakephone" ./internal/cmd/fakephone
    BUILDKIT_PROGRESS=plain compose build --quiet bridge
    compose up -d
    wait_healthy
    : > "${work}/results.txt"
    result "up: $(setting LNB_PROFILE), core healthy"
    echo
    echo "Next, in this terminal:"
    echo "  scripts/owner-run.sh exec setup                    (keep the passphrase in your password manager)"
    echo "  scripts/owner-run.sh exec test-install-bank small"
    echo "  scripts/owner-run.sh exec pair                     (leave it waiting; copy the line under the QR)"
    echo "and in a second terminal:"
    echo "  scripts/owner-run.sh pair '<the line under the QR>'"
    ;;

  exec)
    shift
    compose exec -it bridge /usr/local/bin/lnbridge "$@"
    ;;

  pair)
    [[ $# -eq 2 ]] || fail "usage: scripts/owner-run.sh pair '<the line under the QR>'"
    out="$(phone pair --qr "$2")" || fail "pairing failed: ${out}"
    result "pair: ok"
    ;;

  sync)
    out="$(phone sync)" || fail "sync failed"
    state="$(printf '%s' "${out}" | sed -n 's/.*"state":"\([a-z_]*\)".*/\1/p')"
    result "sync: ${state:-no state}"
    if [[ "${state}" == delivery_ready ]]; then
      out="$(phone import --cut-at 65536)" || fail "import failed"
      if [[ "${out}" == *'"verdict":"accept"'* ]]; then
        result "import (cut and resumed): accepted"
      else
        result "import: not accepted"
      fi
    fi
    ;;

  callbacks)
    ingress="$(ingress_service)"
    if [[ "${2:-}" == --control ]]; then
      [[ "${ingress}" == cloudflared ]] || fail "--control is for cloudflare: Tailscale has no level that logs a path, and CI checks Caddy's"
      # The control: cloudflared at its default level, which logs a failed request's address.
      printf 'services:\n  cloudflared:\n    command: [tunnel, --no-autoupdate, --loglevel, info, run]\n' > "${work}/loud.yaml"
      # At info, cloudflared logs a real callback's whole address: put it back at fatal however this
      # run ends, a failure or Ctrl-C included.
      quiet_again() {
        if compose up -d --force-recreate cloudflared >/dev/null 2>&1; then
          echo "cloudflared is back at fatal."
        else
          echo "owner-run: cloudflared may still log at info; run: scripts/owner-run.sh callbacks" >&2
        fi
      }
      trap quiet_again EXIT
      trap 'exit 130' INT TERM
      compose -f "${work}/loud.yaml" up -d --force-recreate cloudflared >/dev/null
      label="control (cloudflared at info)"
    else
      compose up -d --force-recreate "${ingress}" >/dev/null
      label="${ingress}"
    fi
    since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    sleep 15
    healthy=""
    for _ in {1..60}; do
      if [[ "$(curl -s -m 5 -o /dev/null -w '%{http_code}' "https://$(setting LNB_PHONE_HOST)/healthz" || true)" == 200 ]]; then
        healthy=yes
        break
      fi
      sleep 2
    done
    # A callback that never reaches the ingress leaves its log empty, which would read as a pass.
    [[ -n "${healthy}" ]] || fail "https://$(setting LNB_PHONE_HOST)/healthz never answered 200 through ${ingress}"
    state="$(rand)" code="$(rand)" gc="$(rand)"
    printf '%s\n' "${state}" "${code}" "${gc}" /eb/callback /gc/callback > "${work}/secrets"

    echo "The core stopped..."
    compose stop bridge >/dev/null
    browse 15 "/eb/callback?state=${state}&code=${code}"
    browse 15 "/gc/callback/${gc}?ref=${code}"
    compose start bridge >/dev/null
    wait_healthy

    echo "The core killed while a callback waits..."
    core="$(compose ps -q bridge)"
    docker pause "${core}" >/dev/null
    browse 30 "/eb/callback?state=${state}&code=${code}" &
    sleep 3
    docker kill "${core}" >/dev/null
    wait
    compose up -d bridge >/dev/null
    wait_healthy

    echo "The browser gone before the answer..."
    core="$(compose ps -q bridge)"
    docker pause "${core}" >/dev/null
    browse 3 "/gc/callback/${gc}?ref=${code}"
    sleep 2
    docker unpause "${core}" >/dev/null
    wait_healthy
    sleep 5

    mkdir -p "${work}/logs"
    compose logs --no-color --since "${since}" "${ingress}" > "${work}/logs/${ingress}.log" 2>&1
    compose logs --no-color --since "${since}" bridge > "${work}/logs/bridge.log" 2>&1
    lines="$(wc -l < "${work}/logs/${ingress}.log" | tr -d ' ')"
    if grep -F -q -f "${work}/secrets" "${work}/logs/${ingress}.log"; then
      result "callbacks, ${label}: the ingress log holds a state, code or path (${lines} lines)"
    else
      result "callbacks, ${label}: no state, code or path in the ingress log (${lines} lines)"
      # The control must find what it looks for, or the search proves nothing.
      if [[ "${2:-}" == --control ]]; then
        fail "the control failed: cloudflared at info logged no state, code or path (${lines} lines), so the search is blind"
      fi
    fi
    if grep -F -q -f "${work}/secrets" "${work}/logs/bridge.log"; then
      result "callbacks, ${label}: the core's log holds a state, code or path"
    else
      result "callbacks, ${label}: no state, code or path in the core's log"
    fi
    ;;

  down)
    compose down -v --remove-orphans
    rm -f "${work}/phone.json" "${work}/env-file"
    ;;

  *)
    sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
