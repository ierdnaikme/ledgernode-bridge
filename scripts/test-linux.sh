#!/usr/bin/env bash
# Run Go tests on Linux in Docker, with the pinned SQLCipher built for the container's architecture.
# Some tests run only on Linux; on another system they report themselves as not run.
#
# Usage: scripts/test-linux.sh [go test arguments]   (default: -race ./...)
set -euo pipefail
cd "$(dirname "$0")/.."

image="lnbridge-test:local"
docker build --quiet --target test --tag "${image}" . >/dev/null
if [[ $# -eq 0 ]]; then
  set -- -race ./...
fi
exec docker run --rm --user 65532:65532 --tmpfs /tmp:exec,mode=1777 \
  -e HOME=/tmp -e GOCACHE=/tmp/gocache -e GOFLAGS=-tags=libsqlite3 \
  "${image}" go test "$@"
