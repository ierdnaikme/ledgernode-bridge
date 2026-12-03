#!/usr/bin/env bash
# Tests scripts/verify-image.sh without GitHub: it refuses an unsigned image, an image signed by
# another key and a signed image without the native SBOM, and passes an image signed and attested
# like a release (the control).
#
# The images are small stand-ins built for both platforms, with provenance and an SBOM, and pushed to
# a registry on this machine. A copy of verify-image.sh runs with two settings replaced: the image's
# name (the local registry) and the trust (a key made here instead of the release workflow's
# identity). Every check after them runs as written.
set -euo pipefail

root_directory="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
registry_image='registry:3.1.0@sha256:8a7c1aae9db5028cbc1cfe83e5969d270a50e8bc0b72eef3cc5657542ec383c9'
source_url='https://github.com/ierdnaikme/ledgernode-bridge'

for command in cosign docker git go jq python3; do
  if ! command -v "${command}" >/dev/null 2>&1; then
    echo "required command is not installed: ${command}" >&2
    exit 1
  fi
done

work="$(mktemp -d "${TMPDIR:-/tmp}/lnbridge-verify-test.XXXXXX")"
registry_container="lnbridge-verify-registry-$$"
cleanup() {
  docker rm -f "${registry_container}" >/dev/null 2>&1 || true
  rm -rf "${work}"
}
trap cleanup EXIT

failures=0
pass() { echo "ok: $1"; }
fail() {
  echo "FAILED: $1" >&2
  failures=$((failures + 1))
}

# A fixed port rather than one Docker picks: Docker Desktop may give the Mac and its VM, where
# BuildKit pushes from, different numbers for a port it picked.
port=""
for _ in 1 2 3 4 5; do
  candidate=$((49152 + RANDOM % 10000))
  if docker run -d --name "${registry_container}" -p "127.0.0.1:${candidate}:5000" "${registry_image}" >/dev/null 2>&1; then
    port="${candidate}"
    break
  fi
  docker rm -f "${registry_container}" >/dev/null 2>&1 || true
done
if [[ -z "${port}" ]]; then
  echo "could not start the local registry" >&2
  exit 1
fi
# 127.0.0.1, not localhost: BuildKit may resolve localhost to ::1, where nothing listens.
repository="127.0.0.1:${port}/ledgernode-bridge"
for _ in {1..30}; do
  if curl -fsS "http://127.0.0.1:${port}/v2/" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

# The copy of verify-image.sh. It sources the pins relative to itself.
mkdir -p "${work}/copy/scripts"
cp "${root_directory}/scripts/sqlcipher-pins.env" "${work}/copy/scripts/"
(cd "${work}" && COSIGN_PASSWORD='' cosign generate-key-pair --output-key-prefix trusted >/dev/null 2>&1)
(cd "${work}" && COSIGN_PASSWORD='' cosign generate-key-pair --output-key-prefix other >/dev/null 2>&1)
python3 - "${root_directory}/scripts/verify-image.sh" "${work}/copy/scripts/verify-image.sh" \
  "${repository}" "${work}/trusted.pub" <<'PY'
import re, sys
source, target, repository, key = sys.argv[1:]
text = open(source).read()
image = "expected_image='ghcr.io/ierdnaikme/ledgernode-bridge'\n"
trust = re.compile(r"^cosign_trust=\(\n(?:  .*\n)+\)\n", re.M)
if text.count(image) != 1 or len(trust.findall(text)) != 1:
    sys.exit("verify-image.sh no longer has exactly one image setting and one trust setting")
text = text.replace(image, f"expected_image='{repository}'\n")
text = trust.sub(
    f"cosign_trust=(--key '{key}' --insecure-ignore-tlog=true --allow-http-registry=true)\n", text)
open(target, "w").write(text)
PY
chmod +x "${work}/copy/scripts/verify-image.sh"
changed="$(diff "${root_directory}/scripts/verify-image.sh" "${work}/copy/scripts/verify-image.sh" | grep -c '^>' || true)"
if [[ "${changed}" != 2 ]]; then
  echo "the copy of verify-image.sh differs in ${changed} lines, not in the two settings" >&2
  exit 1
fi

# The stand-in: a static Go program for each platform, built from a Git checkout whose origin is
# the repository's, so the provenance names it as a release's does.
context="${work}/context"
mkdir -p "${context}"
cat >"${context}/main.go" <<'GO'
package main

func main() { println("stand-in") }
GO
printf 'module example.com/standin\n\ngo 1.27\n' >"${context}/go.mod"
for arch in amd64 arm64; do
  (cd "${context}" && CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" go build -trimpath -o "standin-${arch}" .)
done
cat >"${context}/Dockerfile" <<'DOCKERFILE'
FROM scratch
ARG TARGETARCH
ARG VERSION
ARG REVISION
LABEL org.opencontainers.image.version=$VERSION org.opencontainers.image.revision=$REVISION
COPY standin-${TARGETARCH} /standin
ENTRYPOINT ["/standin"]
DOCKERFILE
git -C "${context}" init -q
git -C "${context}" add .
git -C "${context}" -c user.name=test -c user.email=test@example.com commit -q -m stand-in
git -C "${context}" remote add origin "${source_url}"
revision="$(git -C "${context}" rev-parse HEAD)"

# build VERSION: pushes the stand-in under that tag and prints its reference with the digest.
build() {
  local version="$1" metadata="${work}/metadata-$1.json"
  docker buildx build --quiet \
    --platform linux/amd64,linux/arm64 \
    --build-arg "VERSION=${version}" \
    --build-arg "REVISION=${revision}" \
    --attest "type=provenance,mode=max,builder-id=${source_url}/actions/runs/1" \
    --sbom=true \
    --metadata-file "${metadata}" \
    --tag "${repository}:${version}" \
    --push \
    "${context}" >/dev/null || return 1
  printf '%s:%s@%s\n' "${repository}" "${version}" "$(jq -r '."containerimage.digest"' "${metadata}")"
}

# sign KEY IMAGE and attest KEY IMAGE: as the release workflow does, with a local key and no
# transparency log.
sign() {
  COSIGN_PASSWORD='' cosign sign --yes --key "${work}/$1.key" --tlog-upload=false \
    --use-signing-config=false --allow-http-registry=true "$2" >/dev/null 2>&1
}
attest() {
  COSIGN_PASSWORD='' cosign attest --yes --key "${work}/$1.key" --tlog-upload=false \
    --use-signing-config=false --allow-http-registry=true \
    --type cyclonedx --predicate "${work}/native-sbom.cdx.json" "$2" >/dev/null 2>&1
}
"${root_directory}/scripts/native-sbom.sh" "${work}/native-sbom.cdx.json" 2>/dev/null

echo "Building the stand-in images..."
unsigned="$(build v0.0.0-unsigned)"
other="$(build v0.0.0-other)"
no_sbom="$(build v0.0.0-nosbom)"
signed="$(build v0.0.0-signed)"
sign other "${other}"
attest other "${other}"
sign trusted "${no_sbom}"
sign trusted "${signed}"
attest trusted "${signed}"

# expect_refusal NAME IMAGE TEXT: verify-image.sh must fail and say TEXT.
expect_refusal() {
  local output status=0
  output="$("${work}/copy/scripts/verify-image.sh" "$2" 2>&1)" || status=$?
  if [[ "${status}" -ne 0 && "${output}" == *"$3"* && "${output}" != *"PASS SBOM"* ]]; then
    pass "$1 is refused: $(grep -m1 '^FAIL' <<<"${output}")"
  else
    fail "$1: expected a refusal saying \"$3\", got exit ${status}:"$'\n'"${output}"
  fi
}

expect_refusal "an unsigned image" "${unsigned}" "FAIL signature"
expect_refusal "an image signed by another key" "${other}" "FAIL signature"
expect_refusal "a signed image without the native SBOM" "${no_sbom}" "FAIL native SBOM"
expect_refusal "a signed image under another tag" "${signed/:v0.0.0-signed@/:v0.0.0-other@}" "FAIL provenance"

# The control: the image signed and attested like a release passes every check.
status=0
output="$("${work}/copy/scripts/verify-image.sh" "${signed}" 2>&1)" || status=$?
if [[ "${status}" -eq 0 ]] &&
  [[ "$(grep -c '^PASS ' <<<"${output}")" -eq 5 ]]; then
  pass "the signed image passes every check"
  while IFS= read -r line; do echo "    ${line}"; done <<<"${output}"
else
  fail "the signed image: expected five passes, got exit ${status}:"$'\n'"${output}"
fi

# The script as written takes only the release repository's name.
status=0
"${root_directory}/scripts/verify-image.sh" "${signed}" >/dev/null 2>&1 || status=$?
if [[ "${status}" -eq 2 ]]; then
  pass "verify-image.sh as written refuses another repository's image"
else
  fail "verify-image.sh as written took ${signed} (exit ${status})"
fi

if ((failures > 0)); then
  echo "test-verify-image: ${failures} failed" >&2
  exit 1
fi
echo "test-verify-image: ok"
