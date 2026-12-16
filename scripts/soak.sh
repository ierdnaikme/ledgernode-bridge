#!/usr/bin/env bash
set -euo pipefail

export BUILDKIT_PROGRESS=plain
export COMPOSE_PROGRESS=plain

duration="${SOAK_DURATION:-30m}"
sync_interval="${SOAK_SYNC_INTERVAL:-1m}"
admin_interval="${SOAK_ADMIN_INTERVAL:-5m}"

project="lnbridge-soak-$$"
compose=(docker compose -p "${project}" -f deploy/compose.test.yaml)
tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/lnbridge-soak.XXXXXX")"

cleanup() {
  "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "${tmp_dir}"
}
trap cleanup EXIT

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

echo "Building test compose images..."
"${compose[@]}" build --quiet bridge fakephone
"${compose[@]}" up -d --no-build bridge

for _ in {1..30}; do
  "${compose[@]}" exec -T bridge /usr/local/bin/lnbridge healthcheck >/dev/null 2>&1 && break
  sleep 1
done

setup_out="$(PTY_SCRIPT=$'confirm you saved it: \t__ECHO_PASSPHRASE__' \
  pty_exec "${compose[@]}" exec -it bridge /usr/local/bin/lnbridge setup)"
pass="$(printf '%s' "${setup_out}" | tr -d '\r' | sed -n 's/^    \([0-9a-z]\{4\}-[0-9a-z]\{4\}-[0-9a-z]\{4\}-[0-9a-z]\{4\}-[0-9a-z]\{4\}-[0-9a-z]\{4\}\).*/\1/p' | head -n 1)"

PTY_SCRIPT="Passphrase: "$'\t'"${pass}\r" \
  pty_exec "${compose[@]}" exec -it bridge /usr/local/bin/lnbridge test-install-bank small >/dev/null

pair_log="${tmp_dir}/pair.log"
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
"${compose[@]}" run --rm fakephone pair --qr "${qr}" >/dev/null
wait "${pair_pid}"

# Initial sync + import so subsequent soak syncs hit no_changes cleanly.
"${compose[@]}" run --rm fakephone sync >/dev/null
"${compose[@]}" run --rm fakephone import >/dev/null

bridge_cid="$("${compose[@]}" ps -q bridge)"
echo "Starting soak (duration=${duration}, sync=${sync_interval}, admin=${admin_interval})..."

soak_out="${tmp_dir}/soak.out"
"${compose[@]}" run --rm fakephone soak \
  --duration "${duration}" \
  --sync-interval "${sync_interval}" \
  --admin-interval "${admin_interval}" \
  --passphrase "${pass}" >"${soak_out}" 2>&1 &
soak_pid=$!

# Sample container memory while the soak runs.
while kill -0 "${soak_pid}" 2>/dev/null; do
  mem="$(docker stats --no-stream --format '{{.MemUsage}}' "${bridge_cid}" 2>/dev/null || true)"
  printf '[%s] bridge mem: %s\n' "$(date -u +%H:%M:%SZ)" "${mem}"
  sleep 30
done

soak_rc=0
wait "${soak_pid}" || soak_rc=$?
echo "Soak result (rc=${soak_rc}):"
cat "${soak_out}"
if [[ "${soak_rc}" != "0" ]]; then
  exit "${soak_rc}"
fi

# Wait up to 70s for any waiting PageWait vault process to exit, then verify only front (PID 1) runs.
helper_img="golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f"
procs=""
for _ in {1..70}; do
  procs="$(docker run --rm --pid="container:${bridge_cid}" "${helper_img}" ps -eo pid,comm --no-headers | grep lnbridge || true)"
  count="$(printf '%s\n' "${procs}" | grep -c 'lnbridge' || true)"
  if [[ "${count}" == "1" ]]; then
    break
  fi
  sleep 1
done
count="$(printf '%s\n' "${procs}" | grep -c 'lnbridge' || true)"
if [[ "${count}" != "1" ]]; then
  echo "FAIL: expected only 1 lnbridge process (front), found ${count}:" >&2
  printf '%s\n' "${procs}" >&2
  exit 1
fi

final_mem="$(docker stats --no-stream --format '{{.MemUsage}}' "${bridge_cid}" 2>/dev/null || true)"
echo "Final bridge mem: ${final_mem} (1 lnbridge process: front only)"
echo "soak: ok"
