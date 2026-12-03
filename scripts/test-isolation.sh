#!/usr/bin/env bash
# Check that front can't read the vault process's memory (spec/operations.md, section 3), on Linux in
# Docker. Installs lnbridge as the image does (owner root, mode 0111) and a readable copy for the
# control, then runs the test as the container's user, 65532, which also runs front.
#
# Usage: scripts/test-isolation.sh
set -euo pipefail
cd "$(dirname "$0")/.."

image="lnbridge-test:local"
docker build --quiet --target test --tag "${image}" . >/dev/null
exec docker run --rm --tmpfs /tmp:exec,mode=1777 -e GOCACHE=/tmp/gocache \
  "${image}" bash -euo pipefail -c '
    tags=libsqlite3,fakebank
    go build -tags "${tags}" -o /tmp/lnbridge ./cmd/lnbridge
    go test -c -tags "${tags}" -o /tmp/lnbridge.test ./cmd/lnbridge
    install -o root -g root -m 0111 /tmp/lnbridge /usr/local/bin/lnbridge
    install -o root -g root -m 0755 /tmp/lnbridge /usr/local/bin/lnbridge-readable
    install -o root -g root -m 0755 /tmp/lnbridge.test /usr/local/bin/lnbridge.test
    cd /tmp
    LNB_TEST_PROGRAM=/usr/local/bin/lnbridge LNB_TEST_PROGRAM_READABLE=/usr/local/bin/lnbridge-readable \
      setpriv --reuid=65532 --regid=65532 --clear-groups \
      /usr/local/bin/lnbridge.test -test.run "^TestVaultMemoryClosedToFront$" -test.v -test.count=1
  '
