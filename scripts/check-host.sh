#!/usr/bin/env bash
# Checks a Bridge installation on this host: deploy/.env first, then Docker and the running
# containers. Prints PASS, WARN, INFO and FAIL lines and exits 1 if any check failed. It reads .env
# without running it and never prints a token.
#
#   scripts/check-host.sh [--env FILE] [--config-only]
#
# --config-only checks the settings alone, without asking Docker anything.
set -uo pipefail

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
env_file="${repository_root}/deploy/.env"
config_only=false
failures=0

while (($# > 0)); do
  case "$1" in
    --env)
      [[ $# -ge 2 ]] || { echo "usage: scripts/check-host.sh [--env FILE] [--config-only]" >&2; exit 2; }
      env_file="$2"
      shift 2
      ;;
    --config-only)
      config_only=true
      shift
      ;;
    *)
      echo "usage: scripts/check-host.sh [--env FILE] [--config-only]" >&2
      exit 2
      ;;
  esac
done

pass() { printf 'PASS %s\n' "$1"; }
warn() { printf 'WARN %s\n' "$1"; }
info() { printf 'INFO %s\n' "$1"; }
fail() {
  printf 'FAIL %s\n' "$1"
  failures=$((failures + 1))
}

# setting NAME: the value .env gives NAME, as Compose reads it (the last assignment wins; quotes
# around the value are removed). Empty when unset.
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

has_setting() {
  grep -Eq "^[[:space:]]*(export[[:space:]]+)?$1=" "${env_file}"
}

# A lowercase DNS name with at least one dot, labels of letters, digits and inner hyphens.
dns_name() {
  [[ "$1" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] && ((${#1} <= 253))
}

# --- Settings ---------------------------------------------------------------------------------

if [[ ! -r "${env_file}" ]]; then
  fail "no settings file at ${env_file}: copy deploy/.env.example to deploy/.env and fill it in"
  printf 'Found %d problem(s).\n' "${failures}"
  exit 1
fi

profiles="$(setting COMPOSE_PROFILES)"
profile="$(setting LNB_PROFILE)"
phone="$(setting LNB_PHONE_HOST)"
admin="$(setting LNB_ADMIN_HOST)"
compose_file="$(setting COMPOSE_FILE)"
access="$(setting LNB_ACCESS_CONFIRMED)"
gc_sandbox="$(setting LNB_GOCARDLESS_SANDBOX)"
name="$(setting LNB_NAME)"

# LNB_NAME names the containers and the project, as the compose files do; unset, it is bridge.
if [[ -z "${name}" ]]; then
  name=bridge
elif [[ "${name}" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; then
  pass "LNB_NAME is ${name}"
else
  fail "LNB_NAME must be lowercase letters, digits and inner hyphens, at most 63"
fi
project="ledgernode-${name}"

case "${profile}" in
  caddy | cloudflare | tailscale) pass "LNB_PROFILE is ${profile}" ;;
  *) fail "LNB_PROFILE must be caddy, cloudflare or tailscale" ;;
esac
if [[ "${profiles}" == "${profile}" ]]; then
  pass "COMPOSE_PROFILES names the same ingress"
else
  fail "COMPOSE_PROFILES must be exactly LNB_PROFILE (${profile:-unset}), so one ingress runs and Bridge reads its header"
fi

if dns_name "${phone}"; then
  pass "LNB_PHONE_HOST is a name"
else
  fail "LNB_PHONE_HOST must be a lowercase name with a dot, without https:// and without a port"
fi
admin_name="${admin%:*}"
admin_port=""
[[ "${admin}" == *:* ]] && admin_port="${admin##*:}"
if dns_name "${admin_name}"; then
  pass "LNB_ADMIN_HOST is a name"
else
  fail "LNB_ADMIN_HOST must be a lowercase name with a dot, without https://"
fi

case "${profile}" in
  tailscale)
    if [[ "${phone}" == *.ts.net ]]; then
      pass "the phone name is a tailnet name"
    else
      fail "with tailscale, LNB_PHONE_HOST is the node's tailnet name, ${name}.<tailnet>.ts.net"
    fi
    if [[ "${admin}" == "${phone}:8443" ]]; then
      pass "the admin page is on port 8443 of the same name"
    else
      fail "with tailscale, LNB_ADMIN_HOST must be LNB_PHONE_HOST followed by :8443"
    fi
    ;;
  caddy | cloudflare)
    if [[ -n "${admin_port}" ]]; then
      fail "with ${profile}, LNB_ADMIN_HOST takes no port"
    elif [[ "${admin}" == "${phone}" ]]; then
      fail "the admin page needs a name of its own, not the phone API's"
    else
      pass "the admin page has a name of its own"
    fi
    ;;
esac

if [[ "${profile}" == cloudflare ]]; then
  if [[ "${phone#*.}" != *.* || "${admin#*.}" != *.* ]]; then
    # foo.com and bar.com share "com", which is no domain of the owner's.
    fail "with cloudflare, both names must sit one level below your domain, such as bridge.example.com and bridge-admin.example.com"
  elif [[ "${phone#*.}" != "${admin#*.}" ]]; then
    fail "with cloudflare, both names must sit one level below the same domain, such as bridge.example.com and bridge-admin.example.com: the free certificate covers one level"
  else
    pass "both names sit one level below ${phone#*.}"
    labels="${phone#*.}"
    labels="${labels//[^.]/}"
    if ((${#labels} > 1)); then
      warn "if ${phone#*.} is not your Cloudflare zone itself, Cloudflare's free certificate does not cover these names"
    fi
  fi
fi

if has_setting LNB_ADMIN_LOOPBACK; then
  fail "remove LNB_ADMIN_LOOPBACK from .env: compose.loopback.yaml sets it, through COMPOSE_FILE"
fi
case "${compose_file}" in
  "" | compose.yaml) pass "no SSH-tunnel port" ;;
  compose.release.yaml) pass "the released image, no SSH-tunnel port" ;;
  compose.yaml:compose.loopback.yaml | compose.release.yaml:compose.loopback.yaml)
    if [[ "${profile}" == tailscale ]]; then
      fail "the SSH-tunnel port is for caddy and cloudflare; with tailscale the admin page is on the tailnet"
    else
      pass "the SSH-tunnel port is on: 127.0.0.1:8788 on this host"
    fi
    ;;
  *) fail "COMPOSE_FILE must be compose.yaml or compose.release.yaml, either followed by :compose.loopback.yaml, or absent" ;;
esac

case "${access}" in
  "" | 0 | 1) ;;
  *) fail "LNB_ACCESS_CONFIRMED must be 0 or 1" ;;
esac

case "${gc_sandbox}" in
  "" | 0) ;;
  1) warn "LNB_GOCARDLESS_SANDBOX=1 lists GoCardless's synthetic bank: it is for testing; remove it before you connect real banks" ;;
  *) fail "LNB_GOCARDLESS_SANDBOX must be 0 or 1" ;;
esac

tunnel_token="$(setting TUNNEL_TOKEN)"
auth_key="$(setting TS_AUTHKEY)"
if [[ "${profile}" == cloudflare ]]; then
  if [[ -n "${tunnel_token}" ]]; then
    pass "TUNNEL_TOKEN is set"
  else
    fail "with cloudflare, TUNNEL_TOKEN must hold the tunnel's token"
  fi
  if [[ "${access}" == 1 ]]; then
    pass "Cloudflare Access is confirmed in front of ${admin}"
  else
    warn "put Cloudflare Access in front of ${admin}, then set LNB_ACCESS_CONFIRMED=1: without it the sign-in page is on the internet"
  fi
fi
if [[ "${profile}" != tailscale && -n "${auth_key}" ]]; then
  info "TS_AUTHKEY is set but only the tailscale profile uses it"
fi
if [[ "${profile}" != cloudflare && -n "${tunnel_token}" ]]; then
  info "TUNNEL_TOKEN is set but only the cloudflare profile uses it"
fi
unset tunnel_token

if [[ "${config_only}" == true ]]; then
  if [[ "${profile}" == tailscale && -z "${auth_key}" ]]; then
    warn "TS_AUTHKEY is empty: the first start needs it"
  fi
  if ((failures != 0)); then
    printf 'Found %d problem(s).\n' "${failures}"
    exit 1
  fi
  pass "the settings are consistent"
  exit 0
fi

# --- Docker -----------------------------------------------------------------------------------

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  fail "Docker is not installed, or this user can't reach its daemon"
  printf 'Found %d problem(s).\n' "${failures}"
  exit 1
fi

# version_at_least VERSION MIN: compares dotted numbers.
version_at_least() {
  local IFS=.
  local -a have want
  read -r -a have <<<"${1%%[-+]*}"
  read -r -a want <<<"$2"
  local i h w
  for i in 0 1 2; do
    # Digits only, read in base 10: "08" is eight, not a bad octal number.
    h="${have[i]//[^0-9]/}" w="${want[i]//[^0-9]/}"
    h=$((10#${h:-0})) w=$((10#${w:-0}))
    ((h > w)) && return 0
    ((h < w)) && return 1
  done
  return 0
}

engine="$(docker version --format '{{.Server.Version}}' 2>/dev/null)"
if version_at_least "${engine}" 23.0; then
  pass "Docker Engine ${engine}"
else
  fail "Docker Engine 23.0 or newer is needed (found ${engine:-none})"
fi
compose_version="$(docker compose version --short 2>/dev/null)"
if version_at_least "${compose_version#v}" 2.20; then
  pass "Docker Compose ${compose_version}"
else
  fail "Docker Compose 2.20 or newer is needed, as the docker compose plugin (found ${compose_version:-none})"
fi

# The vault's keys and decrypted rows must not reach a disk-backed swap. The equal limits keep them
# out only where the kernel accounts for swap; a host without swap needs no limit. Ask about swap
# itself: a host without swap and a kernel without swap accounting look the same to Docker.
swap_limit="$(docker info --format '{{.SwapLimit}}' 2>/dev/null)"
host_swap=unknown
if [[ "$(uname -s)" == Linux && -r /proc/swaps ]]; then
  if (($(grep -vc '^Filename' /proc/swaps) > 0)); then host_swap=yes; else host_swap=no; fi
fi
if [[ "${swap_limit}" == true ]]; then
  pass "the kernel enforces the memory-plus-swap limit"
elif [[ "${host_swap}" == no ]]; then
  pass "this host has no swap"
elif [[ "${host_swap}" == yes ]]; then
  fail "this host swaps and its kernel ignores the memory-plus-swap limit, so the vault's memory can be written to disk: turn swap off or enable swap accounting"
else
  warn "couldn't tell whether this host swaps; on Linux, run this as a user who can read /proc/swaps"
fi

compose=(docker compose --project-directory "${repository_root}/deploy" --env-file "${env_file}")
if "${compose[@]}" config --quiet 2>/dev/null; then
  pass "docker compose reads the files and settings"
else
  fail "docker compose refuses the files or settings: run docker compose config in deploy/ to see why"
fi

# Whether or not the core runs already: a host switching an installation to tailscale has a core
# but no Tailscale node yet.
if [[ "${profile}" == tailscale && -z "${auth_key}" ]] &&
  ! docker volume inspect "${project}_tailscale-state" >/dev/null 2>&1; then
  fail "TS_AUTHKEY is empty and the node has never signed in: the first start needs it"
fi

state="$(docker inspect --format '{{.State.Status}}' "${name}" 2>/dev/null)"
if [[ -z "${state}" ]]; then
  info "the ${name} container doesn't exist yet: start Bridge, then run this again for the container checks"
else
  if [[ "${state}" == running ]]; then
    pass "the ${name} container is running"
  else
    fail "the ${name} container is ${state}"
  fi
  health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "${name}" 2>/dev/null)"
  case "${health}" in
    healthy) pass "the ${name} container is healthy" ;;
    starting) info "the ${name} container is starting; run this again in a minute" ;;
    *) fail "the ${name} container's health check says ${health:-nothing}" ;;
  esac
  read -r memory memory_swap <<<"$(docker inspect --format '{{.HostConfig.Memory}} {{.HostConfig.MemorySwap}}' "${name}")"
  if ((memory > 0)) && [[ "${memory}" == "${memory_swap}" ]]; then
    pass "the memory limit equals the memory-plus-swap limit"
  else
    fail "the ${name} container's memory limit must equal its memory-plus-swap limit"
  fi
  if [[ "$(docker inspect --format '{{.Config.User}} {{.HostConfig.ReadonlyRootfs}}' "${name}")" == "65532:65532 true" ]]; then
    pass "the core runs as user 65532 on a read-only root"
  else
    fail "the core must run as user 65532 on a read-only root"
  fi
  ports="$(docker port "${name}" 2>/dev/null)"
  if [[ "${compose_file}" == *loopback* ]]; then
    expected="8789/tcp -> 127.0.0.1:8788"
  else
    expected=""
  fi
  if [[ "${ports}" == "${expected}" ]]; then
    pass "the core publishes ${expected:-no port}"
  else
    fail "the core must publish ${expected:-no port}; recreate it with docker compose up -d in deploy/"
  fi
  running_profile="$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "${name}" | sed -n 's/^LNB_PROFILE=//p')"
  if [[ "${running_profile}" == "${profile}" ]]; then
    pass "the running core uses the profile in .env"
  else
    fail "the running core uses ${running_profile:-no profile}, not ${profile}: run docker compose up -d in deploy/"
  fi
  for volume in data identity; do
    mounted="$(docker inspect --format "{{range .Mounts}}{{if eq .Destination \"/${volume}\"}}{{.Type}} {{.Name}}{{end}}{{end}}" "${name}")"
    if [[ "${mounted}" == "volume ${project}_${volume}" ]] && docker volume inspect "${project}_${volume}" >/dev/null 2>&1; then
      pass "volume ${project}_${volume} is on /${volume}"
    else
      fail "/${volume} must be the volume ${project}_${volume}, not ${mounted:-nothing}"
    fi
  done
  info "never copy ${project}_identity: no backup holds it, so a copy of the vault can't be opened elsewhere"
fi

for other in caddy cloudflared tailscale; do
  wanted=false
  case "${profile}:${other}" in caddy:caddy | cloudflare:cloudflared | tailscale:tailscale) wanted=true ;; esac
  other_state="$(docker inspect --format '{{.State.Status}}' "${name}-${other}" 2>/dev/null)"
  if [[ "${wanted}" == true ]]; then
    if [[ "${other_state}" == running ]]; then
      pass "the ${other} container is running"
    elif [[ -n "${state}" ]]; then
      fail "the ${other} container is ${other_state:-missing}"
    fi
  elif [[ "${other_state}" == running ]]; then
    fail "${name}-${other} still runs from another profile: stop it with docker rm -f ${name}-${other}"
  fi
done

if ((failures != 0)); then
  printf 'Found %d problem(s).\n' "${failures}"
  exit 1
fi
pass "all checks passed"
