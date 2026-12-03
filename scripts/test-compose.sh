#!/usr/bin/env bash
# Usage: scripts/test-compose.sh [--release]
#
# Without an argument it runs the test build (with the fake bank) from deploy/compose.test.yaml:
# setup, a bank, pairing, a delivery, an import cut and resumed, and a sync with no changes.
# With --release it runs deploy/compose.release.yaml as an owner would, with the release build made
# here in place of the published image: setup, pairing and a sync with no bank, and the release build
# must refuse the fake bank.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

release=false
case "${1:-}" in
  "") ;;
  --release) release=true ;;
  *)
    echo "usage: scripts/test-compose.sh [--release]" >&2
    exit 2
    ;;
esac

project="lnbridge-test-$$"
env_file="$(mktemp)"
if [[ "${release}" == true ]]; then
  # The settings an owner's .env holds, so a .env in deploy/ is never read.
  printf '%s\n' COMPOSE_PROFILES= LNB_PROFILE=caddy LNB_PHONE_HOST=bridge.example.com \
    LNB_ADMIN_HOST=bridge-admin.example.com >"${env_file}"
  compose=(docker compose -p "${project}" --env-file "${env_file}"
    -f deploy/compose.release.yaml -f deploy/compose.test-release.yaml)
else
  compose=(docker compose -p "${project}" --env-file "${env_file}" -f deploy/compose.test.yaml)
fi

cleanup() {
  "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -f "${env_file}"
}
trap cleanup EXIT

# Helper to drive a PTY command inside the bridge container via python3 pty.
pty_exec() {
  python3 - "$@" <<'PY'
import os, pty, re, select, subprocess, sys, time

cmd = sys.argv[1:]
# Pairs of (expect_regex, send_text) passed via env PTY_SCRIPT as lines "EXPECT\tSEND"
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

echo "Building test compose images..."
if [[ "${release}" == true ]]; then
  docker build --target runtime --tag lnbridge:release-test .
  "${compose[@]}" build fakephone
else
  "${compose[@]}" build bridge fakephone
fi
"${compose[@]}" up -d bridge

for _ in {1..30}; do
  if "${compose[@]}" exec -T bridge /usr/local/bin/lnbridge healthcheck >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
"${compose[@]}" exec -T bridge /usr/local/bin/lnbridge healthcheck

echo "Running setup..."
setup_out="$(PTY_SCRIPT=$'confirm you saved it: \t__ECHO_PASSPHRASE__' \
  pty_exec "${compose[@]}" exec -it bridge /usr/local/bin/lnbridge setup)"
pass="$(printf '%s' "${setup_out}" | sed -n 's/^    \([0-9a-z]\{4\}-[0-9a-z]\{4\}-[0-9a-z]\{4\}-[0-9a-z]\{4\}-[0-9a-z]\{4\}-[0-9a-z]\{4\}\).*/\1/p' | head -n 1 | tr -d '\r')"
if [[ -z "${pass}" ]]; then
  echo "failed to extract passphrase from setup output" >&2
  exit 1
fi

if [[ "${release}" == true ]]; then
  # The control: this is the release build, which has no fake bank.
  echo "Checking that the release build refuses the fake bank..."
  if "${compose[@]}" exec -T bridge /usr/local/bin/lnbridge test-install-bank small >/dev/null 2>&1; then
    echo "the release build installed the fake bank" >&2
    exit 1
  fi
  container="$("${compose[@]}" ps -q bridge)"
  settings="$(docker inspect --format '{{.Config.Image}} {{.Config.User}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.Memory}} {{.HostConfig.MemorySwap}}' "${container}")"
  if [[ "${settings}" != "lnbridge:release-test 65532:65532 true 1073741824 1073741824" ]]; then
    echo "the core does not run as compose.release.yaml says: ${settings}" >&2
    exit 1
  fi
else
  echo "Installing fake bank (small)..."
  PTY_SCRIPT="Passphrase: "$'\t'"${pass}\r" \
    pty_exec "${compose[@]}" exec -it bridge /usr/local/bin/lnbridge test-install-bank small >/dev/null
fi

echo "Running pair..."
pair_log="$(mktemp)"
trap 'rm -f "${pair_log}"; cleanup' EXIT
(
  PTY_SCRIPT="Passphrase: "$'\t'"${pass}\r" \
    pty_exec "${compose[@]}" exec -it bridge /usr/local/bin/lnbridge pair >"${pair_log}" 2>&1
) &
pair_pid=$!

qr=""
for _ in {1..40}; do
  qr="$(tr -d '\r' < "${pair_log}" | grep -E '^\{.*"protocol":"lnbridge-pair".*\}$' | head -n 1 || true)"
  if [[ -n "${qr}" ]]; then
    break
  fi
  sleep 0.25
done
if [[ -z "${qr}" ]]; then
  echo "QR text did not appear:" >&2
  cat "${pair_log}" >&2
  exit 1
fi

pair_res="$("${compose[@]}" run --rm fakephone pair --qr "${qr}")"
echo "Paired: ${pair_res}"
wait "${pair_pid}"

if [[ "${release}" == true ]]; then
  echo "Running a sync with no bank..."
  sync="$("${compose[@]}" run --rm fakephone sync)"
  echo "Sync: ${sync}"
  if [[ "${sync}" != *'"state":"no_changes"'* ]]; then
    echo "expected no_changes, got: ${sync}" >&2
    exit 1
  fi
  echo "test-compose --release: ok"
  exit 0
fi

echo "Running first sync..."
sync1="$("${compose[@]}" run --rm fakephone sync)"
echo "Sync 1: ${sync1}"
if [[ "${sync1}" != *'"state":"delivery_ready"'* ]]; then
  echo "expected delivery_ready, got: ${sync1}" >&2
  exit 1
fi

echo "Importing with cut-and-resume..."
imp="$("${compose[@]}" run --rm fakephone import --cut-at 512)"
echo "Import: ${imp}"
if [[ "${imp}" != *'"verdict":"accept"'* ]] || [[ "${imp}" != *'"imported":1'* ]]; then
  echo "expected accept + imported:1, got: ${imp}" >&2
  exit 1
fi

echo "Running second sync (expect no_changes)..."
sync2="$("${compose[@]}" run --rm fakephone sync)"
echo "Sync 2: ${sync2}"
if [[ "${sync2}" != *'"state":"no_changes"'* ]]; then
  echo "expected no_changes, got: ${sync2}" >&2
  exit 1
fi

echo "test-compose: ok"
