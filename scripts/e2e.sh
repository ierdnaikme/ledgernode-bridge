#!/usr/bin/env bash
set -euo pipefail

export BUILDKIT_PROGRESS=plain
export COMPOSE_PROGRESS=plain

# End-to-end failure scenarios against deploy/compose.test.yaml, or, with --profile caddy, through
# Caddy: deploy/compose.yaml's caddy profile with deploy/compose.test-ingress.yaml, the fake phone on a
# network of its own reaching Caddy over https by the phone name and trusting Caddy's local CA only.
#   scripts/e2e.sh [--profile caddy]
#
# Scenarios:
#   1. history-25k in three batches with cut downloads + stale ack (settled)
#   2. reject of empty-account-name
#   3. revoke during a download
#   4. restore of an older copy on the same host (restored_copy) and on a new host (401)
#   5. vault process killed during a sync (interrupted -> next sync succeeds)
#   6. torn copy (refused -> accept-copy -> succeeds)
#   7. a reject that names nothing (builds_paused -> a new app version -> succeeds)
#   8. too little room on /data (disk_full -> room freed -> succeeds)
#   9. a pairing whose new root can't be made for want of room (rotation_owed -> room freed -> succeeds)
#  10. caddy only: strangers' spoofed X-Forwarded-For is replaced by Caddy, so they share one address
#      and the stranger limit stops them; sent straight to the core, it is not (the control)

profile=""
while (($# > 0)); do
  case "$1" in
    --profile)
      profile="${2:-}"
      shift 2 || { echo "usage: scripts/e2e.sh [--profile caddy]" >&2; exit 2; }
      ;;
    *)
      echo "usage: scripts/e2e.sh [--profile caddy]" >&2
      exit 2
      ;;
  esac
done
[[ -z "${profile}" || "${profile}" == caddy ]] || { echo "e2e: the only profile here is caddy" >&2; exit 2; }

base_project="lnbridge-e2e-$$"
tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/lnbridge-e2e.XXXXXX")"

# compose_argv <project>: sets argv to the docker compose command for one scenario's stack, as a real
# program and arguments, since pty_exec runs it without a shell.
compose_argv() {
  if [[ "${profile}" == caddy ]]; then
    argv=(docker compose -p "$1" --env-file "${tmp_dir}/caddy.env" -f deploy/compose.yaml
      -f deploy/compose.test-ingress.yaml)
  else
    argv=(docker compose -p "$1" -f deploy/compose.test.yaml)
  fi
  # A stack marked by small_disk gets a /data of its own size, so filling it runs out of room there.
  if [[ -f "${tmp_dir}/small-disk-$1" ]]; then
    argv+=(-f "${tmp_dir}/small-disk.yaml")
  fi
}

# small_disk <name>: the stack start_stack makes under this name gets a 64 MiB tmpfs as /data.
small_disk() {
  touch "${tmp_dir}/small-disk-${base_project}-$1"
}

# stack <project> <compose arguments...>: docker compose for one scenario's stack.
stack() {
  local argv
  compose_argv "$1"
  shift
  "${argv[@]}" "$@"
}

# phone <project> <fakephone arguments...>: the fake phone, through Caddy with --profile caddy. Its
# last answer is kept, for the failure report.
phone() {
  local proj="$1"
  shift
  if [[ "${profile}" == caddy ]]; then
    stack "${proj}" run --rm -v "${tmp_dir}/ca-${proj}:/ca:ro" -e SSL_CERT_FILE=/ca/root.crt fakephone \
      --bridge https://bridge.example.com "$@" | tee "${tmp_dir}/last-phone"
  else
    stack "${proj}" run --rm fakephone "$@" | tee "${tmp_dir}/last-phone"
  fi
}

# stack_down <project>: removes the stack with its volumes. The fake phone is in the tools profile,
# and down leaves the volumes of a profile it is not given, so it gets that profile too. Profiles
# given here replace COMPOSE_PROFILES, so the caddy profile is named again.
stack_down() {
  local profiles=(--profile tools)
  if [[ "${profile}" == caddy ]]; then
    profiles+=(--profile caddy)
  fi
  stack "$1" "${profiles[@]}" down -v --remove-orphans
}

# start_stack runs in a command substitution, so it records its project in a file the cleanup reads.
cleanup() {
  local status=$? p
  # A failed assertion shows only one field: show the fake phone's last answer and the end of each
  # stack's logs, which hold no secret (scripts/audit-logs.sh), so a CI run says why.
  if ((status != 0)); then
    echo "--- the fake phone's last answer:" >&2
    cat "${tmp_dir}/last-phone" >&2 2>/dev/null || true
    while read -r p; do
      [[ -n "${p}" ]] || continue
      echo "--- ${p}: the last log lines" >&2
      stack "${p}" logs --no-color --tail 60 >&2 2>/dev/null || true
    done < <(cat "${tmp_dir}/projects" 2>/dev/null)
  fi
  while read -r p; do
    [[ -n "${p}" ]] && stack_down "${p}" >/dev/null 2>&1 || true
  done < <(cat "${tmp_dir}/projects" 2>/dev/null)
  rm -rf "${tmp_dir}"
}
trap cleanup EXIT

cat > "${tmp_dir}/small-disk.yaml" <<'YAML'
volumes:
  data:
    driver: local
    driver_opts:
      type: tmpfs
      device: tmpfs
      o: size=64m,uid=65532,gid=65532,mode=0700
YAML

if [[ "${profile}" == caddy ]]; then
  # The real Caddyfile, with Caddy's own CA instead of a public one.
  mkdir -p "${tmp_dir}/caddy"
  sed 's/^\tadmin off$/\tadmin off\n\tlocal_certs\n\tskip_install_trust/' deploy/caddy/Caddyfile > "${tmp_dir}/caddy/Caddyfile"
  grep -q $'^\tlocal_certs$' "${tmp_dir}/caddy/Caddyfile" || { echo "no local_certs in the test Caddyfile" >&2; exit 1; }
  printf '%s\n' COMPOSE_PROFILES=caddy LNB_PROFILE=caddy LNB_PHONE_HOST=bridge.example.com \
    LNB_ADMIN_HOST=bridge-admin.example.com "LNB_TEST_CADDY_DIR=${tmp_dir}/caddy" > "${tmp_dir}/caddy.env"
fi

pty_exec() {
  python3 - "$@" <<'PY'
import os, pty, re, select, sys, time

cmd = sys.argv[1:]
steps = []
for line in os.environ.get("PTY_SCRIPT", "").splitlines():
    if not line:
        continue
    exp, snd = line.split("\t", 1)
    steps.append((re.compile(exp), snd.replace("\\r", "\r").replace("\\n", "\n")))

pid, fd = pty.fork()
if pid == 0:
    os.execvp(cmd[0], cmd)

buf = b""
step_idx = 0
deadline = time.time() + 60
while time.time() < deadline:
    r, _, _ = select.select([fd], [], [], 0.2)
    if r:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
        while step_idx < len(steps) and steps[step_idx][0].search(buf.decode("utf-8", "replace")):
            snd = steps[step_idx][1]
            if snd == "__ECHO_PASSPHRASE__":
                m = re.search(r"\n    ([0-9a-z]{4}(?:-[0-9a-z]{4}){5})\r?\n", buf.decode("utf-8", "replace"))
                if not m:
                    sys.exit("passphrase not found in output")
                snd = m.group(1) + "\r"
            os.write(fd, snd.encode("utf-8"))
            step_idx += 1
    else:
        wpid, status = os.waitpid(pid, os.WNOHANG)
        if wpid == pid:
            sys.exit(os.waitstatus_to_exitcode(status))

wpid, status = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(status))
PY
}

json_field() {
  python3 -c 'import json, sys; d = json.loads(sys.stdin.read()); v = d.get(sys.argv[1]); print("" if v is None else str(v).lower() if isinstance(v, bool) else v)' "$1"
}

assert_eq() {
  local label="$1" got="$2" want="$3"
  if [[ "${got}" != "${want}" ]]; then
    printf "FAIL [%s]: got '%s', want '%s'\n" "${label}" "${got}" "${want}" >&2
    exit 1
  fi
}

start_stack() {
  local name="$1" scenario="$2" slow_file="${3:-}"
  local proj="${base_project}-${name}"
  echo "${proj}" >> "${tmp_dir}/projects"
  if [[ "${profile}" == caddy ]]; then
    LNB_TEST_SCENARIO="${scenario}" LNB_TEST_SLOW_FILE="${slow_file}" stack "${proj}" up -d --no-build >/dev/null 2>&1
  else
    LNB_TEST_SCENARIO="${scenario}" LNB_TEST_SLOW_FILE="${slow_file}" stack "${proj}" up -d --no-build bridge >/dev/null 2>&1
  fi
  local healthy=false
  for _ in {1..30}; do
    if stack "${proj}" exec -T bridge /usr/local/bin/lnbridge healthcheck >/dev/null 2>&1; then
      healthy=true
      break
    fi
    sleep 1
  done
  if [[ "${healthy}" != true ]]; then
    echo "bridge in ${proj} did not become healthy" >&2
    stack "${proj}" logs bridge >&2
    exit 1
  fi
  if [[ "${profile}" == caddy ]]; then
    # Caddy's root certificate, for the fake phone; then wait until Caddy serves the phone name.
    local root=/data/caddy/pki/authorities/local/root.crt served=false
    mkdir -p "${tmp_dir}/ca-${proj}"
    for _ in {1..30}; do
      if stack "${proj}" exec -T caddy curl -sf -o /dev/null --cacert "${root}" https://bridge.example.com/healthz >/dev/null 2>&1; then
        served=true
        break
      fi
      sleep 1
    done
    [[ "${served}" == true ]] || { echo "Caddy in ${proj} did not serve the phone name" >&2; stack "${proj}" logs caddy >&2; exit 1; }
    stack "${proj}" cp "caddy:${root}" "${tmp_dir}/ca-${proj}/root.crt" >/dev/null 2>&1
    chmod 0644 "${tmp_dir}/ca-${proj}/root.crt"
  fi
  echo "${proj}"
}

# setup_and_pair <project> <scenario> [command]: sets up the vault, installs the fake bank, runs the
# command if one is given, then pairs the fake phone.
setup_and_pair() {
  local proj="$1" scenario="$2" before_pair="${3:-}"
  local argv
  compose_argv "${proj}"
  local compose=("${argv[@]}")
  local setup_out pass pair_log pair_pid qr
  setup_out="$(PTY_SCRIPT=$'confirm you saved it: \t__ECHO_PASSPHRASE__' \
    pty_exec "${compose[@]}" exec -it bridge /usr/local/bin/lnbridge setup)"
  pass="$(printf '%s' "${setup_out}" | tr -d '\r' | sed -n 's/^    \([0-9a-z]\{4\}-[0-9a-z]\{4\}-[0-9a-z]\{4\}-[0-9a-z]\{4\}-[0-9a-z]\{4\}-[0-9a-z]\{4\}\).*/\1/p' | head -n 1)"
  [[ -n "${pass}" ]] || { echo "no passphrase in setup output" >&2; exit 1; }

  PTY_SCRIPT="Passphrase: "$'\t'"${pass}\r" \
    pty_exec "${compose[@]}" exec -it bridge /usr/local/bin/lnbridge test-install-bank "${scenario}" >/dev/null
  if [[ -n "${before_pair}" ]]; then
    "${before_pair}" "${proj}" >&2
  fi

  pair_log="${tmp_dir}/pair-${proj}.log"
  (
    PTY_SCRIPT="Passphrase: "$'\t'"${pass}\r" \
      pty_exec "${compose[@]}" exec -it bridge /usr/local/bin/lnbridge pair >"${pair_log}" 2>&1
  ) &
  pair_pid=$!
  qr=""
  for _ in {1..40}; do
    qr="$(tr -d '\r' < "${pair_log}" | grep -E '^\{.*"protocol":"lnbridge-pair".*\}$' | head -n 1 || true)"
    [[ -n "${qr}" ]] && break
    sleep 0.25
  done
  [[ -n "${qr}" ]] || { echo "QR did not appear" >&2; cat "${pair_log}" >&2; exit 1; }
  phone "${proj}" pair --qr "${qr}" >/dev/null
  wait "${pair_pid}"
  echo "${pass}"
}

echo "Building test compose images..."
BUILDKIT_PROGRESS=plain stack "${base_project}-build" build --quiet bridge fakephone

# Helper image already cached locally (golang:1.27.4-bookworm) for volume/pid inspection without
# pulling extra images.
helper_img="golang:1.27.4-bookworm@sha256:4fa7c968ba93f1635670522dbb01a2c78150443e1385746924566079f36570ea"

# fill_data <project>: fills the small /data until 4 MiB are left, less than a fetch or a new root
# asks for (twice the database plus 8 MiB), but enough for the writes a sync makes before it stops.
fill_data() {
  docker run --rm -v "$1_data:/data" "${helper_img}" sh -c '
    free=$(df -Pk /data | awk "NR == 2 { print \$4 }")
    dd if=/dev/zero of=/data/filler bs=1M count=$((free / 1024 - 4)) status=none
    df -Pk /data | awk "NR == 2 { print \"free on /data: \" \$4 \" KiB\" }"'
}

# free_data <project>: removes what fill_data wrote.
free_data() {
  docker run --rm -v "$1_data:/data" "${helper_img}" rm -f /data/filler
}

# assert_status <label> <project> <line>: lnbridge status, which needs no key, prints the line.
assert_status() {
  local out
  out="$(stack "$2" exec -T bridge /usr/local/bin/lnbridge status)"
  if [[ "${out}" != *"$3"* ]]; then
    echo "FAIL [$1]: expected '$3' in lnbridge status, got: ${out}" >&2
    exit 1
  fi
}

# ---------------------------------------------------------------------------
# Scenario 1: history-25k in three batches with cut downloads + stale ack
# ---------------------------------------------------------------------------
echo "=== Scenario 1: history-25k (3 batches, cut & resume) + stale ack ==="
p1="$(start_stack hist history-25k)"
setup_and_pair "${p1}" history-25k >/dev/null

sync1="$(phone "${p1}" sync)"
assert_eq "hist sync1 state" "$(printf '%s' "${sync1}" | json_field state)" "delivery_ready"

man1="$(phone "${p1}" manifest)"
assert_eq "hist manifest verdict" "$(printf '%s' "${man1}" | json_field verdict)" "accept"
assert_eq "hist manifest batch_count" "$(printf '%s' "${man1}" | json_field batch_count)" "3"

imp1="$(phone "${p1}" import --cut-at 65536)"
assert_eq "hist import verdict" "$(printf '%s' "${imp1}" | json_field verdict)" "accept"
assert_eq "hist import count" "$(printf '%s' "${imp1}" | json_field imported)" "3"
assert_eq "hist import tx" "$(printf '%s' "${imp1}" | json_field transactions)" "25000"

sync2="$(phone "${p1}" sync)"
assert_eq "hist sync2 state" "$(printf '%s' "${sync2}" | json_field state)" "no_changes"

stale_ack="$(phone "${p1}" ack --number 1)"
assert_eq "stale ack result" "$(printf '%s' "${stale_ack}" | json_field result)" "settled"
stack_down "${p1}" >/dev/null

# ---------------------------------------------------------------------------
# Scenario 2: reject of empty-account-name
# ---------------------------------------------------------------------------
echo "=== Scenario 2: reject of empty-account-name ==="
p2="$(start_stack empty empty-account-name)"
c2=(stack "${p2}")
setup_and_pair "${p2}" empty-account-name >/dev/null

sync_e1="$(phone "${p2}" sync)"
assert_eq "empty sync1 state" "$(printf '%s' "${sync_e1}" | json_field state)" "delivery_ready"

imp_e1="$(phone "${p2}" import --reject-first-account)"
assert_eq "empty import rejected" "$(printf '%s' "${imp_e1}" | json_field rejected)" "1"
assert_eq "empty import imported" "$(printf '%s' "${imp_e1}" | json_field imported)" "0"

sync_e2="$(phone "${p2}" sync)"
assert_eq "empty sync2 state" "$(printf '%s' "${sync_e2}" | json_field state)" "no_changes"

status_e="$("${c2[@]}" exec -T bridge /usr/local/bin/lnbridge status)"
if [[ "${status_e}" != *"Rows left out: yes"* ]]; then
  echo "FAIL [empty-account-name status]: expected Rows left out: yes, got: ${status_e}" >&2
  exit 1
fi
stack_down "${p2}" >/dev/null

# ---------------------------------------------------------------------------
# Scenario 3: revoke during a download
# ---------------------------------------------------------------------------
echo "=== Scenario 3: revoke during a download ==="
p3="$(start_stack revoke history-25k)"
c3=(stack "${p3}")
setup_and_pair "${p3}" history-25k >/dev/null

sync_r="$(phone "${p3}" sync)"
assert_eq "revoke sync state" "$(printf '%s' "${sync_r}" | json_field state)" "delivery_ready"

dl_out="${tmp_dir}/dl.json"
dl_err="${tmp_dir}/dl.err"
phone "${p3}" download-stream --pause-after 4096 --pause-for 5s >"${dl_out}" 2>"${dl_err}" &
dl_pid=$!
# Revoke inside the phone's pause: wait until it has read its first bytes, not a fixed time, since
# starting the phone's container takes longer on a slow host.
for _ in {1..120}; do
  grep -qx paused "${dl_err}" && break
  kill -0 "${dl_pid}" 2>/dev/null || break
  sleep 0.25
done
grep -qx paused "${dl_err}" || { echo "the download never started:" >&2; cat "${dl_err}" >&2; exit 1; }
"${c3[@]}" exec -T bridge /usr/local/bin/lnbridge revoke-phone >/dev/null
wait "${dl_pid}"

dl_json="$(cat "${dl_out}")"
if [[ "${profile}" == caddy ]]; then
  # A batch of a few MiB fits in the buffers between the core, Caddy and the phone, so the core has
  # handed over every byte before the revoke and can't cut what Caddy holds. The next request is
  # refused either way.
  echo "through Caddy, download truncated: $(printf '%s' "${dl_json}" | json_field truncated)"
else
  assert_eq "revoke download truncated" "$(printf '%s' "${dl_json}" | json_field truncated)" "true"
fi

man_after="$(phone "${p3}" manifest)"
assert_eq "manifest after revoke status" "$(printf '%s' "${man_after}" | json_field http_status)" "401"
stack_down "${p3}" >/dev/null

# ---------------------------------------------------------------------------
# Scenario 4: restore of an older copy (same host -> restored_copy; new host -> 401)
# ---------------------------------------------------------------------------
echo "=== Scenario 4: restore older copy (same host & new host) ==="
p4="$(start_stack restore small)"
c4=(stack "${p4}")
setup_and_pair "${p4}" small >/dev/null

backup_tar="${tmp_dir}/backup.tar"
"${c4[@]}" exec -T bridge /usr/local/bin/lnbridge backup >"${backup_tar}" 2>/dev/null

# Advance outbox past the backup (manifest v1).
sync_rs1="$(phone "${p4}" sync)"
assert_eq "restore pre-sync state" "$(printf '%s' "${sync_rs1}" | json_field state)" "delivery_ready"
imp_rs1="$(phone "${p4}" import)"
assert_eq "restore pre-import count" "$(printf '%s' "${imp_rs1}" | json_field imported)" "1"

# Same host restore: stop bridge, replace /data/vault from backup while keeping /data/outbox & /identity.
"${c4[@]}" stop bridge >/dev/null
docker run --rm -i -v "${p4}_data:/data" "${helper_img}" \
  sh -c 'rm -rf /data/vault && tar -xf - -C /data && chown -R 65532:65532 /data/vault' <"${backup_tar}"
"${c4[@]}" start bridge >/dev/null
for _ in {1..30}; do
  "${c4[@]}" exec -T bridge /usr/local/bin/lnbridge healthcheck >/dev/null 2>&1 && break
  sleep 1
done

sync_same="$(phone "${p4}" sync)"
assert_eq "same-host restore state" "$(printf '%s' "${sync_same}" | json_field state)" "failed"
assert_eq "same-host restore class" "$(printf '%s' "${sync_same}" | json_field failure_class)" "restored_copy"
assert_eq "same-host restore action" "$(printf '%s' "${sync_same}" | json_field action)" "re_pair"

# New host restore: wipe /identity too (simulating a brand-new host), keep restored /data/vault.
"${c4[@]}" stop bridge >/dev/null
docker run --rm -v "${p4}_identity:/identity" "${helper_img}" sh -c 'rm -rf /identity/*'
"${c4[@]}" start bridge >/dev/null
for _ in {1..30}; do
  "${c4[@]}" exec -T bridge /usr/local/bin/lnbridge healthcheck >/dev/null 2>&1 && break
  sleep 1
done

man_new="$(phone "${p4}" manifest)"
assert_eq "new-host restore manifest status" "$(printf '%s' "${man_new}" | json_field http_status)" "401"
stack_down "${p4}" >/dev/null

# ---------------------------------------------------------------------------
# Scenario 5: vault process killed during a sync
# ---------------------------------------------------------------------------
echo "=== Scenario 5: vault process killed during a sync ==="
p5="$(start_stack kill small /data/slow-sync)"
c5=(stack "${p5}")
setup_and_pair "${p5}" small >/dev/null

# Create the slow file so the fetch pauses inside the vault process.
docker run --rm -v "${p5}_data:/data" "${helper_img}" sh -c 'touch /data/slow-sync && chown 65532:65532 /data/slow-sync'

acc="$(phone "${p5}" sync --no-poll)"
assert_eq "kill sync accepted" "$(printf '%s' "${acc}" | json_field http_status)" "202"
job_id="$(printf '%s' "${acc}" | json_field job_id)"

# Wait for the vault process PID in front's logs, then SIGKILL it from a shared PID namespace.
bridge_cid="$("${c5[@]}" ps -q bridge)"
vault_pid=""
for _ in {1..40}; do
  vault_pid="$("${c5[@]}" logs bridge 2>&1 | sed -n 's/.*started a vault process, pid \([0-9][0-9]*\).*/\1/p' | tail -n 1 || true)"
  # Ensure it's the sync's vault process (not an earlier command's exited PID).
  if [[ -n "${vault_pid}" ]] && docker run --rm --pid="container:${bridge_cid}" "${helper_img}" kill -0 "${vault_pid}" 2>/dev/null; then
    break
  fi
  vault_pid=""
  sleep 0.25
done
[[ -n "${vault_pid}" ]] || { echo "could not find running vault pid" >&2; exit 1; }
docker run --rm --pid="container:${bridge_cid}" "${helper_img}" kill -9 "${vault_pid}"

# Remove the slow file and check the killed job reports failed/interrupted.
docker run --rm -v "${p5}_data:/data" "${helper_img}" rm -f /data/slow-sync
job_res="$(phone "${p5}" job --id "${job_id}")"
assert_eq "killed sync state" "$(printf '%s' "${job_res}" | json_field state)" "failed"
assert_eq "killed sync class" "$(printf '%s' "${job_res}" | json_field failure_class)" "interrupted"

# Next sync succeeds.
sync_after_kill="$(phone "${p5}" sync)"
assert_eq "sync after kill state" "$(printf '%s' "${sync_after_kill}" | json_field state)" "delivery_ready"
stack_down "${p5}" >/dev/null

# ---------------------------------------------------------------------------
# Scenario 6: torn copy refused, then recovered with accept-copy
# ---------------------------------------------------------------------------
echo "=== Scenario 6: torn copy + accept-copy ==="
p6="$(start_stack torn small)"
c6=(stack "${p6}")
pass6="$(setup_and_pair "${p6}" small)"

# Remove checksums and drop an orphaned open mark on /data to simulate a torn copy.
"${c6[@]}" stop bridge >/dev/null
docker run --rm -v "${p6}_data:/data" "${helper_img}" \
  sh -c 'rm -f /data/vault/gen-*/checksums && printf torn > /data/vault/open && chown 65532:65532 /data/vault/open'
"${c6[@]}" start bridge >/dev/null
for _ in {1..30}; do
  "${c6[@]}" exec -T bridge /usr/local/bin/lnbridge healthcheck >/dev/null 2>&1 && break
  sleep 1
done

sync_torn="$(phone "${p6}" sync)"
assert_eq "torn sync state" "$(printf '%s' "${sync_torn}" | json_field state)" "failed"
assert_eq "torn sync class" "$(printf '%s' "${sync_torn}" | json_field failure_class)" "internal"

# Recover with accept-copy, then sync succeeds.
compose_argv "${p6}"
PTY_SCRIPT="Type ACCEPT to continue: "$'\t'"ACCEPT\r"$'\n'"Passphrase: "$'\t'"${pass6}\r" \
  pty_exec "${argv[@]}" exec -it bridge /usr/local/bin/lnbridge accept-copy >/dev/null

sync_ok="$(phone "${p6}" sync)"
assert_eq "sync after accept-copy state" "$(printf '%s' "${sync_ok}" | json_field state)" "delivery_ready"
stack_down "${p6}" >/dev/null

# ---------------------------------------------------------------------------
# Scenario 7: a reject that names nothing pauses builds until the app's version changes
# ---------------------------------------------------------------------------
echo "=== Scenario 7: reject naming nothing (builds_paused) ==="
p7="$(start_stack paused small)"
setup_and_pair "${p7}" small >/dev/null

sync_p1="$(phone "${p7}" sync)"
assert_eq "paused sync1 state" "$(printf '%s' "${sync_p1}" | json_field state)" "delivery_ready"
imp_p1="$(phone "${p7}" import --reject-unnamed)"
assert_eq "paused import rejected" "$(printf '%s' "${imp_p1}" | json_field rejected)" "1"

# Front stores the reject; the next sync's open applies it, and only then does the gate say so.
sync_p2="$(phone "${p7}" sync)"
assert_eq "paused sync2 state" "$(printf '%s' "${sync_p2}" | json_field state)" "failed"
assert_eq "paused sync2 class" "$(printf '%s' "${sync_p2}" | json_field failure_class)" "builds_paused"
assert_eq "paused sync2 action" "$(printf '%s' "${sync_p2}" | json_field action)" "update_software"
assert_status "paused status" "${p7}" "Builds paused: yes"

# A new version of the app ends the pause, and the rejected rows come again.
sync_p3="$(phone "${p7}" --app-version 1.0.1 sync)"
assert_eq "paused sync after update state" "$(printf '%s' "${sync_p3}" | json_field state)" "delivery_ready"
imp_p3="$(phone "${p7}" --app-version 1.0.1 import)"
assert_eq "paused import after update" "$(printf '%s' "${imp_p3}" | json_field imported)" "1"
assert_status "paused status after update" "${p7}" "Builds paused: no"
stack_down "${p7}" >/dev/null

# ---------------------------------------------------------------------------
# Scenario 8: too little room on /data for a fetch
# ---------------------------------------------------------------------------
echo "=== Scenario 8: too little room (disk_full) ==="
small_disk full
p8="$(start_stack full small)"
setup_and_pair "${p8}" small >/dev/null
fill_data "${p8}"

sync_f1="$(phone "${p8}" sync)"
assert_eq "full sync state" "$(printf '%s' "${sync_f1}" | json_field state)" "failed"
assert_eq "full sync class" "$(printf '%s' "${sync_f1}" | json_field failure_class)" "disk_full"
assert_eq "full sync action" "$(printf '%s' "${sync_f1}" | json_field action)" "free_disk_space"

free_data "${p8}"
sync_f2="$(phone "${p8}" sync)"
assert_eq "sync after freeing room state" "$(printf '%s' "${sync_f2}" | json_field state)" "delivery_ready"
stack_down "${p8}" >/dev/null

# ---------------------------------------------------------------------------
# Scenario 9: the pairing's new root can't be made for want of room, so a rotation is owed
# ---------------------------------------------------------------------------
echo "=== Scenario 9: rotation owed after pairing (rotation_owed) ==="
small_disk owed
p9="$(start_stack owed small)"
setup_and_pair "${p9}" small fill_data >/dev/null
if ! tr -d '\r' < "${tmp_dir}/pair-${p9}.log" | grep -q "could not be made yet"; then
  echo "FAIL [owed pair]: pair did not say the new key is owed" >&2
  cat "${tmp_dir}/pair-${p9}.log" >&2
  exit 1
fi
assert_status "owed status" "${p9}" "Rotation owed: yes"

# The sync's open tries the rotation again and still has no room.
sync_o1="$(phone "${p9}" sync)"
assert_eq "owed sync state" "$(printf '%s' "${sync_o1}" | json_field state)" "failed"
assert_eq "owed sync class" "$(printf '%s' "${sync_o1}" | json_field failure_class)" "rotation_owed"
assert_eq "owed sync action" "$(printf '%s' "${sync_o1}" | json_field action)" "check_bridge"

# With room, the next open finishes the rotation and the phone follows the new epoch.
free_data "${p9}"
sync_o2="$(phone "${p9}" sync)"
assert_eq "sync after rotation state" "$(printf '%s' "${sync_o2}" | json_field state)" "delivery_ready"
assert_status "owed status after rotation" "${p9}" "Rotation owed: no"
stack_down "${p9}" >/dev/null

if [[ "${profile}" == caddy ]]; then
  # -------------------------------------------------------------------------
  # Scenario 10: the client address Caddy passes on is the fake phone's own
  # -------------------------------------------------------------------------
  echo "=== Scenario 10: spoofed client addresses through Caddy ==="
  p10="$(start_stack addr small)"
  # Each request claims another address. Caddy replaces the header with the fake phone's address, so
  # the stranger limit (30 a minute per address) stops them.
  through="$(phone "${p10}" strangers --count 40)"
  printf '%s' "${through}" | python3 -c '
import json, sys
s = json.load(sys.stdin)["statuses"]
if set(s) - {"401", "429"} or s.get("401", 0) > 30 or s.get("429", 0) < 10:
    sys.exit("through Caddy, spoofed addresses were not one address: %s" % s)
'
  # Control: straight to the core, from the private network, each claimed address counts on its own.
  direct="$(docker run --rm --network "${p10}_core" lnbridge-fakephone:test --bridge http://bridge:8787 strangers --count 40)"
  printf '%s' "${direct}" | python3 -c '
import json, sys
s = json.load(sys.stdin)["statuses"]
if s != {"401": 40}:
    sys.exit("control: straight to the core, the claimed addresses were limited: %s" % s)
'
  stack_down "${p10}" >/dev/null
  echo "e2e (caddy): all 10 scenarios passed"
else
  echo "e2e: all 9 failure scenarios passed"
fi
