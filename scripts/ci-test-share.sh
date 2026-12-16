#!/usr/bin/env bash
set -euo pipefail

# One share of CI's race tests. TAGS are the build tags, PACKAGES the go list patterns to test, and
# EXCLUDE the packages to leave out of them, so that another share can test them on its own. Every
# excluded package must be among the patterns' packages, so a renamed one can't drop out of every
# share unnoticed. Written for the bash 3.2 that macOS ships too.
#   TAGS=libsqlite3,fakebank PACKAGES=./... EXCLUDE="./internal/vault" scripts/ci-test-share.sh

tags=()
if [[ -n "${TAGS:-}" ]]; then
  tags=(-tags "${TAGS}")
fi
read -r -a patterns <<<"${PACKAGES:?PACKAGES is required}"

packages=()
while IFS= read -r package; do
  packages+=("${package}")
done < <(go list ${tags[@]+"${tags[@]}"} "${patterns[@]}")

for pattern in ${EXCLUDE:-}; do
  skip="$(go list ${tags[@]+"${tags[@]}"} "${pattern}")"
  kept=()
  for package in "${packages[@]}"; do
    [[ "${package}" == "${skip}" ]] || kept+=("${package}")
  done
  if ((${#kept[@]} == ${#packages[@]})); then
    echo "ci-test-share: ${pattern} is not among ${PACKAGES}" >&2
    exit 1
  fi
  packages=(${kept[@]+"${kept[@]}"})
done
if ((${#packages[@]} == 0)); then
  echo "ci-test-share: no package left to test" >&2
  exit 1
fi

echo "ci-test-share: testing ${#packages[@]} packages"
go test -race ${tags[@]+"${tags[@]}"} "${packages[@]}"
