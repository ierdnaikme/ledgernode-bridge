#!/usr/bin/env bash
# Stop every vault operation at every fault point it passes, by a real kill, an injected I/O error and
# a full disk, and check what is left (spec/storage.md, section 8). Runs on Linux in Docker, with a
# tmpfs limited in size and in inodes for the full-disk runs (a marker is an empty file, which needs
# an inode but no block). Ends with a control run that must find failures.
#
# Usage: scripts/crashcheck.sh
set -euo pipefail
cd "$(dirname "$0")/.."

image="lnbridge-test:local"
docker build --quiet --target test --tag "${image}" . >/dev/null
exec docker run --rm --user 65532:65532 \
  --tmpfs /tmp:exec,mode=1777 --tmpfs /small:size=96m,nr_inodes=4096,mode=1777 \
  -e HOME=/tmp -e GOCACHE=/tmp/gocache -e LNB_TEST_ARGON2_KIB=8192 \
  "${image}" bash -euo pipefail -c '
    go build -tags libsqlite3,fakebank -o /tmp/crashcheck ./internal/cmd/crashcheck
    /tmp/crashcheck -mode kill -work /tmp/kill
    /tmp/crashcheck -mode ioerror -work /tmp/ioerror
    /tmp/crashcheck -mode fulldisk -work /small/fulldisk
    LNB_TEST_MUTANT=checksums-before-marks /tmp/crashcheck -mode kill -ops open-close -work /tmp/control -expect-failures >/tmp/control.log
    echo "control: the broken step was noticed"
  '
