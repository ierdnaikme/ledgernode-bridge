#!/usr/bin/env bash
# Print the cgo environment for the private SQLCipher sysroot.
#
# Bridge cannot be built or tested without it, because internal/sqlcipher refuses to compile
# unless the `libsqlite3` build tag selects the pinned SQLCipher library instead of a bundled
# plaintext SQLite amalgamation.
#
# Usage:
#   eval "$(scripts/sqlcipher-env.sh)"
#   go test ./...
set -euo pipefail

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

host_os="$(uname -s | tr '[:upper:]' '[:lower:]')"
host_arch="$(uname -m)"
case "${host_arch}" in
  x86_64 | amd64) host_arch="amd64" ;;
  aarch64 | arm64) host_arch="arm64" ;;
esac

sysroot="${SQLCIPHER_SYSROOT:-${repository_root}/third_party/sqlcipher/${host_os}-${host_arch}}"

if [[ ! -f "${sysroot}/lib/libsqlite3.a" ]]; then
  echo "# no sysroot at ${sysroot}; run scripts/build-sqlcipher.sh first" >&2
  exit 1
fi

# The driver's own cgo directive already supplies -lsqlite3. GNU ld resolves static archives in one
# pass, so the ordering there is repeated explicitly; Apple's linker resolves archives without that
# constraint and warns about the duplicate, so it is omitted.
if [[ "${host_os}" == "linux" ]]; then
  link_flags="-L${sysroot}/lib -lsqlite3 -lcrypto -lm -ldl -lpthread"
else
  link_flags="-L${sysroot}/lib -lcrypto"
fi

echo "export CGO_ENABLED=1"
echo "export CGO_CFLAGS='-I${sysroot}/include'"
echo "export CGO_LDFLAGS='${link_flags}'"
echo "export GOFLAGS='-tags=libsqlite3'"
