#!/usr/bin/env bash
# Fails if the staged and committed files contain something that must not be published.
# It needs only Git, so it runs the same way in the commit hook and in CI.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

self=':!scripts/check-public-tree.sh'
failed=0

fail() {
  echo "check-public-tree: $1" >&2
  printf '%s\n' "$2" | sed 's/^/  /' >&2
  failed=1
}

# grep_tracked <extra git grep flags> <pattern> <pathspec...>: prints file names and line numbers.
# The matching text is left out on purpose, so a secret never reaches a CI log. `git grep` exits 1
# when nothing matches; any other failure must not look like a pass.
grep_tracked() {
  local flags="$1" pattern="$2" out status=0
  shift 2
  out="$(git grep --cached -nIE ${flags:+"$flags"} -e "$pattern" -- "$@")" || status=$?
  if [ "$status" -gt 1 ]; then
    echo "check-public-tree: git grep failed ($status)" >&2
    exit 2
  fi
  [ -z "$out" ] || printf '%s\n' "$out" | cut -d: -f1,2
}

# 1. A tracked file that .gitignore excludes was added by force.
ignored="$(git ls-files -ci --exclude-per-directory=.gitignore)"
[ -z "$ignored" ] || fail "ignored files are tracked" "$ignored"

# 2. Credentials. Patterns are narrow, so a hit is worth reading.
secrets='-----BEGIN ([A-Z]+ )*PRIVATE KEY-----'
secrets="$secrets|tskey-[a-z]+-[A-Za-z0-9]{6,}"
secrets="$secrets|gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,}"
secrets="$secrets|AKIA[0-9A-Z]{16}"
hits="$(grep_tracked '' "$secrets" . "$self")"
[ -z "$hits" ] || fail "possible credentials" "$hits"

# 3. Details of one person's machine or network.
hits="$(grep_tracked '' '/Users/[A-Za-z]|\.tail[0-9a-f]{4,8}\.ts\.net' . "$self")"
[ -z "$hits" ] || fail "personal paths or tailnet names" "$hits"

# 4. References to the ignored plans: their file names and numbering (decisions such as D3, B2 or I5,
# milestones such as M14, steps such as S3). Only in prose: in code, B64 or an SVG path's M8 is not one.
hits="$(grep_tracked '-w' '[DGQRIBMS][0-9]{1,2}|design-summary|ready-for-agent' '*.md')"
[ -z "$hits" ] || fail "references to internal plans" "$hits"

# 5. The ignored notes by path or by phase, in any file. AGENTS.md names the directory on purpose.
hits="$(grep_tracked '-i' 'phase-[1-5]|docs/internal/' . "$self" ':!AGENTS.md')"
[ -z "$hits" ] || fail "references to internal notes" "$hits"

[ "$failed" -eq 0 ] || exit 1
echo "check-public-tree: ok"
