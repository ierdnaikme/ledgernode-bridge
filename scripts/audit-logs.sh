#!/usr/bin/env bash
# Bridge's log audit, in two parts.
#
# 1. No production log call may name a payload-shaped field, a secret or a protocol identifier in its
#    format string. A grep gate: reviewers can see and extend the vocabulary.
# 2. The bank callbacks, end to end: TestCallbacksLeaveNoSecretInTheLogs runs Bridge's processes against
#    fake providers, connects a bank through each, and writes every log line and every file Bridge
#    wrote, with the states, codes and secrets it used. This script then searches the first for the
#    second. A control run makes front log a state on purpose; the search must find it, or the
#    audit is blind.
#
# It prints file names and counts only, never a value it looks for.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

forbidden='amount|balance|currency|iban|remittance|counterparty|description|entry_reference|payload|plaintext|authorization|password|passphrase|device_token|private_key|access_token|refresh_token|secret_id|secret_key|requisition|institution_id|agreement|state=|code='
sealed='recovery_key|recovery_code|unlock_credential|device_credential|root_key|storage_key|database_key|bearer=|credential=|challenge=|boot_id|slot_id|job_id|export_id'

# A log call: the log package, a logger or logf, slog, or a print to standard error or output. Case is
# ignored, so "IBAN" or "Passphrase" in a message counts as much as the lower-case field name.
logcall="((log|logger|logf|slog)\.?(printf|print|println|logf|info|warn|error|debug)?\(|fprint(f|ln)?\((os\.)?std(err|out),)"
pattern="${logcall}[^\"]*\"[^\"]*(${forbidden}|${sealed})"

# Control: the pattern catches each kind of call on a line that names a field.
control="$(mktemp -d)"
printf '%s\n' 'log.Printf("IBAN %s", v)' 'slog.Info("Passphrase set")' \
  'fmt.Fprintf(stderr, "the Authorization header %s", h)' >"$control/x.go"
caught="$(grep -Eic "${pattern}" "$control/x.go" || true)"
rm -rf "$control"
if [ "$caught" != 3 ]; then
  echo "audit-logs: the control failed: the pattern caught $caught of 3 planted log calls"
  exit 1
fi

if matches="$(grep -rEin --include='*.go' --exclude='*_test.go' --exclude-dir=third_party "${pattern}" .)"; then
  echo "audit-logs: a production log call names a forbidden field:"
  echo "${matches}"
  exit 1
fi

# SQLCipher must never install a log hook: its diagnostics can quote SQL with financial values.
if matches="$(grep -rEn --include='*.go' --include='*.c' --include='*.h' --exclude='*_test.go' \
  --exclude-dir=third_party 'SQLITE_CONFIG_LOG|sqlite3_log' .)"; then
  echo "audit-logs: SQLCipher logging must stay off:"
  echo "${matches}"
  exit 1
fi

eval "$(scripts/sqlcipher-env.sh)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# run_audit <dir> [extra env...]: runs the callback test, which writes into dir.
run_audit() {
  local dir="$1"
  shift
  mkdir -p "$dir"
  env LNB_AUDIT_DIR="$dir" "$@" go test -count=1 -tags libsqlite3,fakebank \
    -run '^TestCallbacksLeaveNoSecretInTheLogs$' ./cmd/lnbridge/ >"$dir.out" 2>&1 || {
    echo "audit-logs: the callback run failed:"
    grep -v 'ld: warning' "$dir.out" | tail -40
    exit 1
  }
  if [ ! -s "$dir/needles" ] || [ -z "$(ls -A "$dir/files")" ]; then
    echo "audit-logs: the callback run wrote nothing to search"
    exit 1
  fi
}

# found <dir>: how many needles appear in any file.
found() {
  local dir="$1" n=0 needle
  while IFS= read -r needle; do
    [ -n "$needle" ] || continue
    if grep -rlqF -- "$needle" "$dir/files"; then
      grep -rlF -- "$needle" "$dir/files" | sed "s|$dir/files/|  in |"
      n=$((n + 1))
    fi
  done <"$dir/needles"
  echo "$n"
}

run_audit "$work/clean"
clean="$(found "$work/clean")"
if [ "$(tail -n1 <<<"$clean")" != 0 ]; then
  echo "audit-logs: Bridge wrote down a callback's state or code, or a secret:"
  sed '$d' <<<"$clean"
  exit 1
fi

run_audit "$work/planted" LNB_AUDIT_PLANT=1
planted="$(found "$work/planted")"
if [ "$(tail -n1 <<<"$planted")" = 0 ]; then
  echo "audit-logs: the control failed: a state logged on purpose was not found, so the search sees nothing"
  exit 1
fi

files="$(find "$work/clean/files" -type f | wc -l | tr -d ' ')"
needles="$(grep -c . "$work/clean/needles")"
echo "audit-logs: ok ($needles values searched for in $files files; the planted state was found)"
