#!/usr/bin/env bash
# The release workflow's dry run on this machine: every step of .github/workflows/release.yml except
# pushing, signing and attesting, which need GitHub.
#
# Usage: scripts/test-release-packaging.sh [--platforms LIST]   (default linux/amd64,linux/arm64)
#
# It checks the tree, writes the native SBOM, collects the licences, runs govulncheck with the
# toolchain go.mod pins, renders deploy/compose.release.yaml for every profile, builds the image for
# every platform, and reads the licences out of the image built for this machine. The other platform
# builds under emulation, which takes a long time; --platforms with one platform skips it.
# govulncheck needs the SQLCipher sysroot (scripts/build-sqlcipher.sh, or SQLCIPHER_SYSROOT).
set -euo pipefail

root_directory="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
platforms="linux/amd64,linux/arm64"
while (($# > 0)); do
  case "$1" in
    --platforms)
      platforms="${2:?--platforms needs a list}"
      shift
      ;;
    *)
      echo "usage: scripts/test-release-packaging.sh [--platforms LIST]" >&2
      exit 2
      ;;
  esac
  shift
done

work="$(mktemp -d "${TMPDIR:-/tmp}/lnbridge-release.XXXXXX")"
local_image="lnbridge:release-packaging-$$"
container=""
cleanup() {
  if [[ -n "${container}" ]]; then
    docker rm -f "${container}" >/dev/null 2>&1 || true
  fi
  docker image rm "${local_image}" >/dev/null 2>&1 || true
  rm -rf "${work}"
}
trap cleanup EXIT
cd "${root_directory}"

step() { printf '\n== %s\n' "$1"; }

step "public tree"
scripts/check-public-tree.sh

step "native SBOM"
scripts/native-sbom.sh "${work}/native-sbom.cdx.json"
jq -e '[.components[].name] == ["sqlcipher", "openssl"]' "${work}/native-sbom.cdx.json" >/dev/null
echo "SQLCipher and OpenSSL, from scripts/sqlcipher-pins.env"

step "licences"
scripts/collect-go-licenses.sh "${work}/go-modules"
# Every linked module is named in THIRD_PARTY_NOTICES.md, so a new one can't arrive unannounced.
missing=0
while IFS= read -r module; do
  if ! grep -Fq "\`${module%@*}\`" THIRD_PARTY_NOTICES.md; then
    echo "THIRD_PARTY_NOTICES.md does not name ${module%@*}" >&2
    missing=1
  fi
done <"${work}/go-modules/MODULES.txt"
((missing == 0)) || exit 1
echo "THIRD_PARTY_NOTICES.md names every linked module"

step "govulncheck"
toolchain="go$(go mod edit -json | jq -r .Go)"
# shellcheck disable=SC1090 # the environment scripts/sqlcipher-env.sh prints
eval "$(scripts/sqlcipher-env.sh)"
GOTOOLCHAIN="${toolchain}" go run golang.org/x/vuln/cmd/govulncheck@latest ./...

step "release compose"
image="$(sed -n 's/^    image: \(ghcr\.io\/ierdnaikme\/ledgernode-bridge:.*\)$/\1/p' deploy/compose.release.yaml)"
if [[ -z "${image}" ]]; then
  echo "deploy/compose.release.yaml names no published image" >&2
  exit 1
fi
for profile in caddy cloudflare tailscale; do
  rendered="$(
    COMPOSE_PROFILES="${profile}" LNB_PROFILE="${profile}" \
      docker compose --env-file deploy/.env.example -f deploy/compose.release.yaml config --format json
  )"
  jq -e --arg image "${image}" '
    .services.bridge.image == $image and
    (.services.bridge | has("build") | not) and
    (.services | keys | length) == 2
  ' <<<"${rendered}" >/dev/null || {
    echo "the ${profile} profile does not render as the pinned core and one ingress" >&2
    exit 1
  }
  echo "${profile}: the core from ${image}, and its ingress"
done
if [[ "${image}" == *"@sha256:$(printf '0%.0s' {1..64})" ]]; then
  echo "note: the digest is still the placeholder, as it is until the first release"
fi

step "image for ${platforms}"
created="$(date -u -r "$(git log -1 --format=%ct)" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null ||
  date -u --date="@$(git log -1 --format=%ct)" +%Y-%m-%dT%H:%M:%SZ)"
build_args=(--build-arg VERSION=v0.0.0-dry-run --build-arg "REVISION=$(git rev-parse HEAD)" --build-arg "CREATED=${created}")
docker buildx build --platform "${platforms}" --target runtime "${build_args[@]}" \
  --provenance=false --sbom=false --output "type=oci,dest=${work}/image.oci.tar" .
index="$(tar -xOf "${work}/image.oci.tar" index.json)"
manifest_digest="$(jq -r '.manifests[0].digest | sub("^sha256:"; "")' <<<"${index}")"
built="$(tar -xOf "${work}/image.oci.tar" "blobs/sha256/${manifest_digest}" |
  jq -r '[.manifests[]? | "\(.platform.os)/\(.platform.architecture)"] | sort | join(",")')"
if [[ -z "${built}" ]]; then
  # One platform gives a single manifest rather than an index.
  built="${platforms}"
fi
wanted="$(tr ',' '\n' <<<"${platforms}" | sort | paste -sd, -)"
if [[ "${built}" != "${wanted}" ]]; then
  echo "the image holds ${built}, not ${wanted}" >&2
  exit 1
fi
echo "built ${built}"

step "licences in the image"
docker buildx build --target runtime "${build_args[@]}" --provenance=false --sbom=false \
  --load --tag "${local_image}" . >/dev/null 2>&1
container="$(docker create "${local_image}")"
docker cp "${container}:/usr/share/doc/lnbridge" "${work}/doc"
go_version="$(sed -n 's/^FROM golang:\([0-9.]*\)-.*/\1/p' Dockerfile)"
for file in THIRD_PARTY_NOTICES.md LICENSE licenses/OpenSSL-3.5.7-LICENSE.txt "licenses/Go-${go_version}-LICENSE.txt"; do
  if [[ ! -s "${work}/doc/${file}" ]]; then
    echo "the image lacks /usr/share/doc/lnbridge/${file}" >&2
    exit 1
  fi
done
if ! diff -u "${work}/go-modules/MODULES.txt" "${work}/doc/go-modules/MODULES.txt"; then
  echo "the image's module list differs from this checkout's" >&2
  exit 1
fi
echo "the notices, the native and Go licences, and $(wc -l <"${work}/doc/go-modules/MODULES.txt" | tr -d ' ') module licences"

step "the binary's version"
# The tag v0.0.0-dry-run must reach the binary as 0.0.0-dry-run: a change of version ends what a
# rejected batch left, so a release that kept the development name would never end it.
docker cp "${container}:/usr/local/bin/lnbridge" "${work}/lnbridge"
chmod u+r "${work}/lnbridge"
# The string exists only where the linker set it; the development name stays in the binary either way.
if ! grep -aq '0\.0\.0-dry-run' "${work}/lnbridge"; then
  echo "the binary doesn't report 0.0.0-dry-run, the version it was built with" >&2
  exit 1
fi
echo "0.0.0-dry-run"

echo
echo "test-release-packaging: ok (nothing was pushed or signed)"
