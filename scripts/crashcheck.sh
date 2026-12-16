#!/usr/bin/env bash
# Stop every vault operation at every fault point it passes, by a real kill, an injected I/O error,
# a full disk and a modelled power cut, and check what is left (spec/storage.md, section 8). Runs on
# Linux in Docker, with a tmpfs limited in size and in inodes for the full-disk runs (a marker is an
# empty file, which needs an inode but no block). Ends with control runs that must find failures.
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
    /tmp/crashcheck -mode powercut -work /tmp/powercut
    LNB_TEST_MUTANT=checksums-before-marks /tmp/crashcheck -mode kill -ops open-close -work /tmp/control -expect-failures >/tmp/control.log
    echo "control: an open that removes the checksum file before its marks was noticed"
    LNB_TEST_MUTANT=pointer-no-dirsync /tmp/crashcheck -mode powercut -ops change-passphrase -work /tmp/control-power -expect-failures >/tmp/control-power.log
    echo "control: a pointer written without syncing its directory was noticed"
    LNB_TEST_MUTANT=statements-before-manifest /tmp/crashcheck -mode kill -ops outbox-ack -work /tmp/control-outbox -expect-failures >/tmp/control-outbox.log
    echo "control: deleting stored statements before writing the manifest was noticed"
    LNB_TEST_MUTANT=pair-without-markers /tmp/crashcheck -mode kill -ops pair -work /tmp/control-pair -expect-failures >/tmp/control-pair.log
    echo "control: a pairing that ends the old phone without its marker was noticed"
  '
