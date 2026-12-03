#!/usr/bin/env bash
# Cut the power under the vault on real file systems (spec/storage.md, section 8). Each file system
# (ext4, XFS, btrfs) gets a loop device behind dm-flakey. For every operation, crashcheck stops after
# each sync, rename, delete or new file, the device drops every write from then on, and the file
# system is unmounted and mounted again: what is left is what a power cut there leaves, as the file
# system's own journal and log replay it. The check after each cut wants exactly one complete
# generation (and the one an upgrade keeps), and the next open finishing the change.
#
# Periodic writeback is turned off while it runs (and turned back on after), so every write that was
# not synced is lost at the cut, not only the ones the kernel had not written yet. Before the
# operations, a probe shows on each file system that the device keeps synced data and drops unsynced
# data and an unsynced rename; after them, the file system's own checker must find it clean. Control
# runs, with one known step of the vault broken, must find failures.
#
# Needs Linux, Docker (to build the harness, unless CRASHCHECK_BIN names one), sudo, dmsetup with the
# flakey target, losetup, and mkfs for each file system. It works only on loop files under the work
# directory, never on an existing disk.
#
# Usage: scripts/crashcheck-devices.sh [-f ext4,xfs,btrfs] [-o op,op] [-w work-dir] [-s image-size]
#        scripts/crashcheck-devices.sh device <state-file> drop|remount   (called by crashcheck)
set -euo pipefail

self="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
# A device's state file sets these.
dm_name="" loop="" sectors="" mnt="" mount_opts=""

# --- device actions, called by crashcheck between the cut and the check ---------------------------

if [ "${1:-}" = device ]; then
  # shellcheck disable=SC1090 # written by this script below
  . "$2"
  case "$3" in
    drop)
      # --nolockfs: suspending must not freeze the file system, since a freeze writes everything out.
      sudo dmsetup suspend --nolockfs "${dm_name}"
      sudo dmsetup load "${dm_name}" --table "0 ${sectors} flakey ${loop} 0 0 180 1 drop_writes"
      sudo dmsetup resume "${dm_name}"
      ;;
    remount)
      sudo umount "${mnt}"
      sudo dmsetup suspend "${dm_name}"
      sudo dmsetup load "${dm_name}" --table "0 ${sectors} flakey ${loop} 0 180 0"
      sudo dmsetup resume "${dm_name}"
      sudo mount -o "${mount_opts}" "/dev/mapper/${dm_name}" "${mnt}"
      ;;
    *)
      echo "device: unknown action $3" >&2
      exit 2
      ;;
  esac
  exit 0
fi

# --- the run --------------------------------------------------------------------------------------

file_systems="ext4,xfs,btrfs"
ops=""
work="${CRASHCHECK_DEVICES_DIR:-/var/tmp/lnb-crashcheck-devices}"
image_size="2G"
while getopts "f:o:w:s:" flag; do
  case "${flag}" in
    f) file_systems="${OPTARG}" ;;
    o) ops="${OPTARG}" ;;
    w) work="${OPTARG}" ;;
    s) image_size="${OPTARG}" ;;
    *) exit 2 ;;
  esac
done

[ "$(uname -s)" = Linux ] || { echo "crashcheck-devices: needs Linux" >&2; exit 2; }
case "${work}" in
  *[[:space:]]*) echo "crashcheck-devices: the work directory must not contain spaces" >&2; exit 2 ;;
esac
sudo modprobe dm_flakey
sudo dmsetup targets | grep -q '^flakey' || { echo "crashcheck-devices: no dm-flakey target" >&2; exit 2; }

mkdir -p "${work}"
work="$(cd "${work}" && pwd)"
log="${work}/run.log"
: >"${log}"
say() { printf '%s\n' "$*" | tee -a "${log}"; }

repo="$(cd "$(dirname "$0")/.." && pwd)"
bin="${CRASHCHECK_BIN:-}"
if [ -z "${bin}" ]; then
  bin="${work}/crashcheck"
  image="lnbridge-test:local"
  docker build --quiet --target test --tag "${image}" "${repo}" >/dev/null
  docker run --rm --user "$(id -u):$(id -g)" -v "${work}:/out" -e HOME=/tmp -e GOCACHE=/tmp/gocache \
    "${image}" go build -tags libsqlite3,fakebank -o /out/crashcheck ./internal/cmd/crashcheck
fi
export LNB_TEST_ARGON2_KIB=8192

# Writeback off while the run lasts: the flusher never wakes, dirty data never expires, and XFS
# writes its log only when asked.
writeback_keys="vm.dirty_writeback_centisecs vm.dirty_expire_centisecs fs.xfs.xfssyncd_centisecs"
declare -A saved=()
# shellcheck disable=SC2329 # called by cleanup, from the EXIT trap
restore_writeback() {
  for k in ${writeback_keys}; do
    [ -n "${saved[$k]:-}" ] && sudo sysctl -q -w "$k=${saved[$k]}" || true
  done
}

teardown() {
  local fs="$1" state="${work}/$1.env"
  [ -f "${state}" ] || return 0
  # shellcheck disable=SC1090 # written by this script below
  . "${state}"
  mountpoint -q "${mnt}" && sudo umount "${mnt}"
  sudo dmsetup info "${dm_name}" >/dev/null 2>&1 && sudo dmsetup remove "${dm_name}"
  [ -n "${loop}" ] && sudo losetup -d "${loop}" 2>/dev/null || true
  rm -f "${state}" "${work}/${fs}.img"
}

# shellcheck disable=SC2329 # the EXIT trap
cleanup() {
  restore_writeback
  IFS=, read -r -a all <<<"${file_systems}"
  for fs in "${all[@]}"; do teardown "${fs}" || true; done
}
trap cleanup EXIT

setup() {
  local fs="$1" img="${work}/$1.img" mnt="${work}/$1-mnt" dm_name="lnb-crashcheck-$1" loop sectors opts
  teardown "${fs}"
  if sudo dmsetup info "${dm_name}" >/dev/null 2>&1; then
    echo "crashcheck-devices: ${dm_name} is left from another run; remove it first" >&2
    exit 2
  fi
  truncate -s "${image_size}" "${img}"
  loop="$(sudo losetup --find --show "${img}")"
  sectors="$(sudo blockdev --getsz "${loop}")"
  sudo dmsetup create "${dm_name}" --table "0 ${sectors} flakey ${loop} 0 180 0"
  case "${fs}" in
    ext4) sudo mkfs.ext4 -q -F "/dev/mapper/${dm_name}"; opts="commit=600" ;;
    xfs) sudo mkfs.xfs -q -f "/dev/mapper/${dm_name}"; opts="defaults" ;;
    btrfs) sudo mkfs.btrfs -q -f "/dev/mapper/${dm_name}" >/dev/null; opts="commit=300" ;;
    *) echo "crashcheck-devices: unknown file system ${fs}" >&2; exit 2 ;;
  esac
  mkdir -p "${mnt}"
  cat >"${work}/${fs}.env" <<EOF
dm_name=${dm_name}
loop=${loop}
sectors=${sectors}
mnt=${mnt}
mount_opts=${opts}
EOF
  sudo mount -o "${opts}" "/dev/mapper/${dm_name}" "${mnt}"
  sudo chown "$(id -u):$(id -g)" "${mnt}"
}

# probe shows that the device keeps what was synced and drops what was not: data, a new file and a
# rename whose directory was not synced.
# shellcheck disable=SC2329 # called through check
probe() {
  local fs="$1" state="${work}/$1.env" mnt d
  # shellcheck disable=SC1090 # written by this script above
  . "${state}"
  d="${mnt}/probe"
  mkdir -p "${d}"
  printf 'kept' >"${d}/synced"
  printf 'old' >"${d}/renamed"
  printf 'new' >"${d}/renamed.tmp"
  sync "${d}/synced" "${d}/renamed" "${d}/renamed.tmp" "${d}" "${mnt}"
  printf 'more' >>"${d}/synced"
  printf 'lost' >"${d}/unsynced"
  mv "${d}/renamed.tmp" "${d}/renamed"
  "${self}" device "${state}" drop
  "${self}" device "${state}" remount
  local ok=1
  [ "$(cat "${d}/synced")" = kept ] || { say "  probe: synced data not as synced: $(cat "${d}/synced")"; ok=0; }
  [ ! -s "${d}/unsynced" ] || { say "  probe: an unsynced new file survived"; ok=0; }
  [ "$(cat "${d}/renamed")" = old ] || { say "  probe: an unsynced rename survived"; ok=0; }
  rm -rf "${d}"
  sync -f "${mnt}"
  [ "${ok}" = 1 ]
}

# shellcheck disable=SC2329,SC2024 # called through check; the log is the user's own file
fsck_clean() {
  local fs="$1" state="${work}/$1.env"
  # shellcheck disable=SC1090 # written by this script above
  . "${state}"
  sudo umount "${mnt}"
  local rc=0
  case "${fs}" in
    ext4) sudo e2fsck -fn "/dev/mapper/${dm_name}" >>"${log}" 2>&1 || rc=$? ;;
    xfs) sudo xfs_repair -n "/dev/mapper/${dm_name}" >>"${log}" 2>&1 || rc=$? ;;
    btrfs) sudo btrfs check --readonly "/dev/mapper/${dm_name}" >>"${log}" 2>&1 || rc=$? ;;
  esac
  sudo mount -o "${mount_opts}" "/dev/mapper/${dm_name}" "${mnt}"
  return "${rc}"
}

say "crashcheck-devices: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
say "kernel $(uname -r) $(uname -m)"
say "revision $(git -C "${repo}" rev-parse --short HEAD 2>/dev/null || echo unknown)"
say "tools: $(mkfs.ext4 -V 2>&1 | head -1); $(mkfs.xfs -V 2>&1 | head -1); $(mkfs.btrfs --version 2>&1 | head -1); $(sudo dmsetup version 2>&1 | tr '\n' ' ')"

sudo modprobe xfs 2>/dev/null || true
for k in ${writeback_keys}; do
  saved[$k]="$(sysctl -n "$k" 2>/dev/null || true)"
done
sudo sysctl -q -w vm.dirty_writeback_centisecs=0 vm.dirty_expire_centisecs=360000
sudo sysctl -q -w fs.xfs.xfssyncd_centisecs=720000 2>/dev/null || true
say "writeback off: $(sysctl vm.dirty_writeback_centisecs vm.dirty_expire_centisecs fs.xfs.xfssyncd_centisecs 2>/dev/null | tr '\n' ' ')"

failed=0
check() { # check <name> <command...>: one line, passed or failed
  local name="$1"
  shift
  if "$@" >>"${log}" 2>&1; then say "passed  ${name}"; else say "FAILED  ${name}"; failed=1; fi
}

IFS=, read -r -a fs_list <<<"${file_systems}"
for fs in "${fs_list[@]}"; do
  say "== ${fs}"
  setup "${fs}"
  # shellcheck disable=SC1090 # written by setup
  . "${work}/${fs}.env"
  say "mount: $(findmnt -no FSTYPE,OPTIONS "${mnt}")"
  check "${fs} probe: synced data kept, unsynced data, file and rename dropped" probe "${fs}"
  device="${self} device ${work}/${fs}.env"
  args=(-mode blockcut -device "${device}")
  [ -n "${ops}" ] && args+=(-ops "${ops}")
  started=$(date +%s)
  rc=0
  "${bin}" "${args[@]}" -work "${mnt}/run" >"${work}/${fs}-ops.out" 2>&1 || rc=$?
  tee -a "${log}" <"${work}/${fs}-ops.out" | sed -n 's/^blockcut /  /p'
  if [ "${rc}" = 0 ]; then
    say "passed  ${fs} power cuts ($(($(date +%s) - started)) s)"
  else
    say "FAILED  ${fs} power cuts (exit ${rc})"
    failed=1
  fi
  rm -rf "${mnt}/run"
  check "${fs} file system clean after every cut" fsck_clean "${fs}"
  # Controls: a broken step must be noticed on this file system too, or the run proves nothing.
  for control in checksums-before-marks:open-close statements-before-manifest:outbox-ack pair-without-markers:pair; do
    check "${fs} control ${control%%:*} noticed" env LNB_TEST_MUTANT="${control%%:*}" \
      "${bin}" -mode blockcut -device "${device}" -ops "${control#*:}" -work "${mnt}/control" -expect-failures
    rm -rf "${mnt}/control"
  done
  # A pointer renamed without syncing its directory: whether a cut can lose that rename depends on
  # the file system's journal (a later fsync in the same directory may commit it), so this is
  # recorded, not required.
  rc=0
  LNB_TEST_MUTANT=pointer-no-dirsync "${bin}" -mode blockcut -device "${device}" -ops change-passphrase \
    -work "${mnt}/control" >"${work}/${fs}-dirsync.out" 2>&1 || rc=$?
  say "info    ${fs} pointer without directory sync: $(grep -m1 '^blockcut' "${work}/${fs}-dirsync.out" | sed 's/^blockcut //')"
  rm -rf "${mnt}/control"
  teardown "${fs}"
done

if [ "${failed}" = 0 ]; then say "crashcheck-devices: passed"; else say "crashcheck-devices: FAILED (see ${log})"; fi
exit "${failed}"
