#!/usr/bin/env bash
# Build the pinned SQLCipher and OpenSSL sources into a private sysroot.
#
# Bridge links SQLCipher through github.com/mattn/go-sqlite3's `libsqlite3` build tag, which
# expects an `sqlite3.h` header and an `-lsqlite3` archive. SQLCipher's own build already produces
# exactly those names, so this sysroot satisfies that contract without renaming anything.
#
# Usage:
#   scripts/build-sqlcipher.sh [sysroot]
#
# The default sysroot is third_party/sqlcipher/<os>-<arch>, which is git-ignored. Its cache marker
# fingerprints the complete recipe as well as the source archives. Print the matching cgo
# environment with scripts/sqlcipher-env.sh.
set -euo pipefail

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/sqlcipher-pins.env
source "${repository_root}/scripts/sqlcipher-pins.env"

# Applied to the whole native build rather than only to OpenSSL, which is where the one known
# timestamp comes from: the reproducible-builds contract is what every source here honours, and a
# future pin that starts stamping its own build date should not be able to reintroduce the drift.
export SOURCE_DATE_EPOCH="${NATIVE_SOURCE_DATE_EPOCH}"

host_os="$(uname -s | tr '[:upper:]' '[:lower:]')"
host_arch="$(uname -m)"
case "${host_arch}" in
  x86_64 | amd64) host_arch="amd64" ;;
  aarch64 | arm64) host_arch="arm64" ;;
  *)
    echo "unsupported architecture: ${host_arch}" >&2
    exit 1
    ;;
esac

sysroot="${1:-${repository_root}/third_party/sqlcipher/${host_os}-${host_arch}}"
work="${SQLCIPHER_BUILD_DIR:-${sysroot}/.build}"
jobs="${SQLCIPHER_BUILD_JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)}"

sha256_file() {
  local path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${path}" | cut -d' ' -f1
  else
    shasum -a 256 "${path}" | cut -d' ' -f1
  fi
}

sha256_stdin() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | cut -d' ' -f1
  else
    shasum -a 256 | cut -d' ' -f1
  fi
}

openssl_configuration='no-shared no-tests no-docs no-apps no-legacy --libdir=lib'
sqlcipher_configuration='--disable-shared --disable-tcl --disable-amalgamation --with-tempstore=yes'
script_sha256="$(sha256_file "${BASH_SOURCE[0]}")"
recipe_fingerprint="$({
  printf '%s\n' \
    "openssl-version=${OPENSSL_VERSION}" \
    "openssl-url=${OPENSSL_URL}" \
    "openssl-sha256=${OPENSSL_SHA256}" \
    "openssl-configure=${openssl_configuration}" \
    "sqlcipher-version=${SQLCIPHER_VERSION}" \
    "sqlcipher-url=${SQLCIPHER_URL}" \
    "sqlcipher-sha256=${SQLCIPHER_SHA256}" \
    "sqlcipher-tag-object=${SQLCIPHER_TAG_OBJECT}" \
    "sqlcipher-commit=${SQLCIPHER_COMMIT}" \
    "sqlcipher-configure=${sqlcipher_configuration}" \
    "sqlcipher-cflags=${SQLCIPHER_CFLAGS}" \
    "native-source-date-epoch=${NATIVE_SOURCE_DATE_EPOCH}" \
    "build-script-sha256=${script_sha256}"
} | sha256_stdin)"

if [[ -f "${sysroot}/lib/libsqlite3.a" && -f "${sysroot}/include/sqlite3.h" && -f "${sysroot}/lib/libcrypto.a" ]]; then
  if [[ "$(cat "${sysroot}/.pins" 2>/dev/null || true)" == "${recipe_fingerprint}" ]]; then
    echo "sysroot already built at ${sysroot}"
    exit 0
  fi
  echo "pinned sources changed; rebuilding ${sysroot}"
  rm -rf "${sysroot}"
fi

mkdir -p "${sysroot}" "${work}"

verify_checksum() {
  local file="$1" expected="$2"
  local actual
  actual="$(sha256_file "${file}")"
  if [[ "${actual}" != "${expected}" ]]; then
    echo "checksum mismatch for ${file}" >&2
    echo "  expected ${expected}" >&2
    echo "  actual   ${actual}" >&2
    exit 1
  fi
}

download() {
  local url="$1" destination="$2" expected="$3"
  if [[ ! -f "${destination}" ]]; then
    echo "downloading ${url}"
    curl -fsSL --retry 3 --max-time 600 -o "${destination}.partial" "${url}"
    mv "${destination}.partial" "${destination}"
  fi
  verify_checksum "${destination}" "${expected}"
}

openssl_archive="${work}/openssl-${OPENSSL_VERSION}.tar.gz"
sqlcipher_archive="${work}/sqlcipher-${SQLCIPHER_VERSION}.tar.gz"
download "${OPENSSL_URL}" "${openssl_archive}" "${OPENSSL_SHA256}"
download "${SQLCIPHER_URL}" "${sqlcipher_archive}" "${SQLCIPHER_SHA256}"

echo "building OpenSSL ${OPENSSL_VERSION}"
rm -rf "${work}/openssl-${OPENSSL_VERSION}"
tar xzf "${openssl_archive}" -C "${work}"
openssl_license="${repository_root}/licenses/OpenSSL-${OPENSSL_VERSION}-LICENSE.txt"
if [[ ! -f "${openssl_license}" ]] || \
  ! cmp -s "${work}/openssl-${OPENSSL_VERSION}/LICENSE.txt" "${openssl_license}"; then
  echo "pinned OpenSSL licence is missing or differs from the verified source archive" >&2
  exit 1
fi
(
  cd "${work}/openssl-${OPENSSL_VERSION}"
  # A static, app-free, doc-free build: Bridge needs libcrypto only, and a shared object
  # would have to be copied into the distroless runtime and tracked separately.
  ./Configure no-shared no-tests no-docs no-apps no-legacy \
    --prefix="${sysroot}" --libdir=lib >/dev/null
  make -j"${jobs}" build_libs >/dev/null
  make install_dev >/dev/null
)

echo "building SQLCipher ${SQLCIPHER_VERSION}"
rm -rf "${work}/sqlcipher-${SQLCIPHER_VERSION}"
tar xzf "${sqlcipher_archive}" -C "${work}"
(
  cd "${work}/sqlcipher-${SQLCIPHER_VERSION}"
  # --disable-amalgamation builds directly from the pinned source tree and removes the otherwise
  # mutable system-Tcl build input. Compile SQLCipher's bundled JimTcl bootstrap explicitly so
  # configure cannot select an arbitrary host tclsh (and to avoid macOS tclsh's broken exec error
  # pipe under sandboxed builds).
  # --with-tempstore=yes sets SQLITE_TEMP_STORE=2 so temporary tables never reach the filesystem.
  "${CC_FOR_BUILD:-cc}" -O2 -o jimsh0 autosetup/jimsh0.c
  ./configure \
    --prefix="${sysroot}" \
    --disable-shared \
    --disable-tcl \
    --disable-amalgamation \
    --with-tempstore=yes \
    CFLAGS="-O2 ${SQLCIPHER_CFLAGS} -I${sysroot}/include" \
    LDFLAGS="-L${sysroot}/lib -lcrypto" >/dev/null
  # SQLCipher's extra codec objects are declared before DEPS_OBJ_COMMON in the upstream makefile,
  # so GNU make expands away their generated-header prerequisites. Prebuild those reviewed
  # generated headers explicitly before allowing a parallel library build.
  make -j"${jobs}" keywordhash.h opcodes.h parse.h pragma.h sqlite3.h >/dev/null
  make -j"${jobs}" libsqlite3.a >/dev/null
  make install-lib install-headers >/dev/null
)

for artifact in "lib/libsqlite3.a" "lib/libcrypto.a" "include/sqlite3.h"; do
  if [[ ! -f "${sysroot}/${artifact}" ]]; then
    echo "missing expected artifact ${sysroot}/${artifact}" >&2
    exit 1
  fi
done

printf '%s' "${recipe_fingerprint}" >"${sysroot}/.pins"

# Remove the extracted trees but keep the verified archives: the build directory may be an external
# cache mount that cannot be unlinked, and a retained archive makes a rebuild cheap without
# re-downloading anything.
rm -rf "${work}/openssl-${OPENSSL_VERSION}" "${work}/sqlcipher-${SQLCIPHER_VERSION}"

echo "sysroot ready at ${sysroot}"
echo "run: eval \"\$(scripts/sqlcipher-env.sh)\""
