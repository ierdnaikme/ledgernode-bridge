#!/usr/bin/env bash
# Checks that a Bridge image was built and signed by this repository's release workflow, from a tag.
#
# Usage: scripts/verify-image.sh [--rebuild] ghcr.io/ierdnaikme/ledgernode-bridge:<tag>@sha256:<digest>
#
# It checks, in order: the keyless signature, the signed SBOM of the native libraries, the two
# platforms, the build provenance and the image's SBOM. With --rebuild it then builds the binary from
# this checkout, which must be at the image's revision, and compares it with the image's.
#
# While the image is private, set REGISTRY_USERNAME and REGISTRY_PASSWORD (for example
# REGISTRY_PASSWORD="$(gh auth token)"). cosign gets them as flags, and Docker's registry reads get
# them through a temporary Docker configuration that is removed on exit; your own Docker login is
# neither needed nor changed.
set -euo pipefail

root_directory="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/sqlcipher-pins.env
source "${root_directory}/scripts/sqlcipher-pins.env"

# What a release is. scripts/test-verify-image.sh replaces exactly these two settings in a copy of
# this file, to sign with a local key and push to a local registry; every other check runs unchanged.
expected_image='ghcr.io/ierdnaikme/ledgernode-bridge'
cosign_trust=(
  --certificate-identity-regexp '^https://github\.com/ierdnaikme/ledgernode-bridge/\.github/workflows/release\.yml@refs/tags/v[^/]+$'
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'
)

expected_source='https://github.com/ierdnaikme/ledgernode-bridge'
build_type='https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md'
image=""
rebuild=false

usage() {
  echo "usage: scripts/verify-image.sh [--rebuild] ${expected_image}:<tag>@sha256:<digest>" >&2
}

require_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "required command is not installed: $1" >&2
    exit 1
  fi
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

while (($# > 0)); do
  case "$1" in
    --rebuild) rebuild=true ;;
    -h | --help)
      usage
      exit 0
      ;;
    --*)
      echo "unknown option: $1" >&2
      usage
      exit 2
      ;;
    *)
      if [[ -n "${image}" ]]; then
        echo "unexpected argument: $1" >&2
        usage
        exit 2
      fi
      image="$1"
      ;;
  esac
  shift
done

if [[ -z "${image}" ]]; then
  usage
  exit 2
fi
# The name must be exactly the release repository's, the tag a version, the digest complete.
reference="${image#"${expected_image}:"}"
if [[ "${reference}" == "${image}" || ! "${reference}" =~ ^(v[0-9A-Za-z][A-Za-z0-9._-]{0,126})@sha256:[0-9a-f]{64}$ ]]; then
  echo "the image must be ${expected_image}:v<version>@sha256:<64 lowercase hex characters>" >&2
  exit 2
fi
requested_version="${BASH_REMATCH[1]}"

require_command cosign
require_command docker
require_command jq

temporary=()
cleanup_steps=()
cleanup() {
  local step
  for step in ${cleanup_steps[@]+"${cleanup_steps[@]}"}; do
    eval "${step}" >/dev/null 2>&1 || true
  done
  if ((${#temporary[@]} > 0)); then
    rm -rf "${temporary[@]}"
  fi
}
trap cleanup EXIT

registry_login=()
registry_config=""
if [[ -n "${REGISTRY_USERNAME:-}" || -n "${REGISTRY_PASSWORD:-}" ]]; then
  registry_login=(--registry-username "${REGISTRY_USERNAME:?set REGISTRY_USERNAME too}"
    --registry-password "${REGISTRY_PASSWORD:?set REGISTRY_PASSWORD too}")
  # A copy of the Docker configuration with this login in it: the same plugins, builders and
  # context, so buildx still runs, and no credential helper.
  docker_config="${DOCKER_CONFIG:-${HOME}/.docker}"
  registry_config="$(mktemp -d "${TMPDIR:-/tmp}/lnbridge-verify-config.XXXXXX")"
  temporary+=("${registry_config}")
  for entry in cli-plugins contexts buildx; do
    if [[ -e "${docker_config}/${entry}" ]]; then
      ln -s "${docker_config}/${entry}" "${registry_config}/${entry}"
    fi
  done
  (
    umask 077
    jq -n \
      --arg registry "${expected_image%%/*}" \
      --arg auth "$(printf '%s:%s' "${REGISTRY_USERNAME}" "${REGISTRY_PASSWORD}" | base64 | tr -d '\n')" \
      --argjson user "$(cat "${docker_config}/config.json" 2>/dev/null || echo '{}')" '
        {auths: {($registry): {auth: $auth}}} +
        ($user | {currentContext, cliPluginsExtraDirs} | with_entries(select(.value != null)))
      ' >"${registry_config}/config.json"
  )
fi

# registry_docker runs docker with the temporary login, when there is one.
registry_docker() {
  if [[ -n "${registry_config}" ]]; then
    DOCKER_CONFIG="${registry_config}" docker "$@"
  else
    docker "$@"
  fi
}

if ! cosign verify "${cosign_trust[@]}" ${registry_login[@]+"${registry_login[@]}"} "${image}" >/dev/null; then
  echo "FAIL signature: the image is not signed by the release workflow of ${expected_source}" >&2
  if ((${#registry_login[@]} == 0)); then
    echo "(or the registry refused to show it: for a private package set REGISTRY_USERNAME and REGISTRY_PASSWORD)" >&2
  fi
  exit 1
fi
echo "PASS signature: signed by the release workflow"

if ! native_attestations="$(
  cosign verify-attestation --type cyclonedx \
    "${cosign_trust[@]}" ${registry_login[@]+"${registry_login[@]}"} "${image}" 2>/dev/null
)"; then
  echo "FAIL native SBOM: no SBOM of the native libraries is signed by the release workflow" >&2
  exit 1
fi
if ! native_sbom_summary="$(
  jq -s -e -r \
    --arg predicate_type 'https://cyclonedx.org/bom' \
    --arg sqlcipher_version "${SQLCIPHER_VERSION}" \
    --arg sqlcipher_sha256 "${SQLCIPHER_SHA256}" \
    --arg sqlcipher_tag_object "${SQLCIPHER_TAG_OBJECT}" \
    --arg sqlcipher_commit "${SQLCIPHER_COMMIT}" \
    --arg openssl_version "${OPENSSL_VERSION}" \
    --arg openssl_sha256 "${OPENSSL_SHA256}" '
      def property($component; $name):
        [$component.properties[]? | select(.name == $name) | .value];
      def exact_component($components; $name; $version; $sha256):
        [
          $components[] |
          select(
            .type == "library" and
            .name == $name and
            .version == $version and
            .purl == ("pkg:generic/" + $name + "@" + $version) and
            ([.hashes[]? | select(.alg == "SHA-256") | .content] == [$sha256])
          )
        ];
      [
        .[] |
        .payload | @base64d | fromjson |
        select(.predicateType == $predicate_type) |
        .predicate |
        select(.bomFormat == "CycloneDX" and .specVersion == "1.5") |
        (.components // []) as $components |
        exact_component($components; "sqlcipher"; $sqlcipher_version; $sqlcipher_sha256) as $sqlcipher |
        exact_component($components; "openssl"; $openssl_version; $openssl_sha256) as $openssl |
        select(
          ($sqlcipher | length) == 1 and
          ($openssl | length) == 1 and
          property($sqlcipher[0]; "lnbridge:source-tag-object") == [$sqlcipher_tag_object] and
          property($sqlcipher[0]; "lnbridge:source-commit") == [$sqlcipher_commit]
        )
      ] |
      if length == 0 then
        error("no signed native SBOM matches the pinned sources")
      else
        "SQLCipher \($sqlcipher_version) and OpenSSL \($openssl_version), the pinned sources"
      end
    ' <<<"${native_attestations}"
)"; then
  echo "FAIL native SBOM: no signed SBOM of the native libraries matches scripts/sqlcipher-pins.env" >&2
  exit 1
fi
echo "PASS native SBOM: ${native_sbom_summary}"

index_json="$(registry_docker buildx imagetools inspect "${image}" --raw)"
if ! platform_summary="$(
  jq -er '
    [
      .manifests[] |
      select(.platform.os != "unknown" or .platform.architecture != "unknown") |
      "\(.platform.os)/\(.platform.architecture)"
    ] | sort |
    if . == ["linux/amd64", "linux/arm64"] then
      join(", ")
    else
      error("the image must hold exactly one linux/amd64 and one linux/arm64 image")
    end
  ' <<<"${index_json}"
)"; then
  echo "FAIL platforms: the image must hold exactly linux/amd64 and linux/arm64" >&2
  exit 1
fi
echo "PASS platforms: ${platform_summary}"

provenance_json="$(registry_docker buildx imagetools inspect "${image}" --format '{{json .Provenance}}')"
if ! provenance_summary="$(
  jq -er \
    --arg build_type "${build_type}" \
    --arg source "${expected_source}" \
    --arg version "${requested_version}" '
    [
      {platform: "linux/amd64", statement: .["linux/amd64"].SLSA},
      {platform: "linux/arm64", statement: .["linux/arm64"].SLSA}
    ] as $items |
    if any($items[]; .statement == null) then
      error("a platform has no SLSA provenance")
    elif any($items[];
      .statement.buildDefinition.buildType != $build_type or
      .statement.buildDefinition.externalParameters.request.root.request.args["vcs:source"] != $source or
      (.statement.buildDefinition.externalParameters.request.root.request.args["vcs:revision"] |
        test("^[0-9a-f]{40}$") | not) or
      .statement.buildDefinition.externalParameters.request.root.request.args["vcs:revision"] !=
        .statement.buildDefinition.externalParameters.request.args["build-arg:REVISION"] or
      .statement.buildDefinition.externalParameters.request.args["build-arg:VERSION"] != $version or
      (.statement.runDetails.builder.id | startswith($source + "/actions/runs/") | not)
    ) then
      error("the provenance does not name this repository, the revision, the tag and its workflow run")
    else
      $items[] |
      "  \(.platform): revision " +
      "\(.statement.buildDefinition.externalParameters.request.root.request.args["vcs:revision"]), " +
      "run \(.statement.runDetails.builder.id)"
    end
  ' <<<"${provenance_json}"
)"; then
  echo "FAIL provenance: it must name this repository, a commit, the requested tag and a workflow run" >&2
  exit 1
fi
echo "PASS provenance:"
printf '%s\n' "${provenance_summary}"

sbom_json="$(registry_docker buildx imagetools inspect "${image}" --format '{{json .SBOM}}')"
if ! sbom_summary="$(
  jq -er '
    [
      {platform: "linux/amd64", document: .["linux/amd64"].SPDX},
      {platform: "linux/arm64", document: .["linux/arm64"].SPDX}
    ] as $items |
    if any($items[];
      .document == null or
      .document.spdxVersion != "SPDX-2.3" or
      ((.document.packages // []) | length) == 0
    ) then
      error("a platform has no SPDX 2.3 SBOM, or an empty one")
    else
      $items[] | "  \(.platform): \(.document.packages | length) packages"
    end
  ' <<<"${sbom_json}"
)"; then
  echo "FAIL SBOM: each platform needs a non-empty SPDX 2.3 SBOM" >&2
  exit 1
fi
echo "PASS SBOM:"
printf '%s\n' "${sbom_summary}"

if [[ "${rebuild}" != true ]]; then
  exit 0
fi

require_command git

platform="$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}')"
case "${platform}" in
  linux/amd64 | linux/arm64) ;;
  *)
    echo "--rebuild needs a linux/amd64 or linux/arm64 Docker engine, not ${platform}" >&2
    exit 1
    ;;
esac

work_directory="$(mktemp -d "${TMPDIR:-/tmp}/lnbridge-verify.XXXXXX")"
temporary+=("${work_directory}")
local_image="lnbridge:verify-rebuild-$$"
cleanup_steps+=("docker image rm ${local_image}")

# Docker keeps a pulled image under its name and digest, without the tag.
pulled="${expected_image}@${image##*@}"
registry_docker pull --platform "${platform}" "${pulled}" >/dev/null
label() {
  docker image inspect --format "{{index .Config.Labels \"org.opencontainers.image.$1\"}}" "${pulled}"
}
version="$(label version)"
revision="$(label revision)"
created="$(label created)"
if [[ "${version}" != "${requested_version}" ]]; then
  echo "the image's version label is ${version}, not ${requested_version}" >&2
  exit 1
fi
if [[ ! "${revision}" =~ ^[0-9a-f]{40}$ ]]; then
  echo "the image's revision label is not a commit" >&2
  exit 1
fi
if [[ ! "${created}" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]]; then
  echo "the image's created label is not a UTC time" >&2
  exit 1
fi

checkout_revision="$(git -C "${root_directory}" rev-parse HEAD)"
if [[ "${checkout_revision}" != "${revision}" ]]; then
  echo "this checkout is at ${checkout_revision}, the image was built from ${revision}" >&2
  echo "check out that revision before --rebuild" >&2
  exit 1
fi

docker buildx build \
  --platform "${platform}" \
  --build-arg "VERSION=${version}" \
  --build-arg "REVISION=${revision}" \
  --build-arg "CREATED=${created}" \
  --provenance=false \
  --sbom=false \
  --load \
  --tag "${local_image}" \
  "${root_directory}"

copy_binary() {
  local container
  container="$(docker create --platform "${platform}" "$1")"
  cleanup_steps+=("docker rm -f ${container}")
  docker cp "${container}:/usr/local/bin/lnbridge" "$2"
  # The image installs it with mode 0111, and docker cp keeps the mode.
  chmod u+r "$2"
}
copy_binary "${pulled}" "${work_directory}/published"
copy_binary "${local_image}" "${work_directory}/rebuilt"

published_hash="$(sha256_file "${work_directory}/published")"
rebuilt_hash="$(sha256_file "${work_directory}/rebuilt")"
if [[ "${published_hash}" != "${rebuilt_hash}" ]]; then
  echo "FAIL rebuild: the binaries differ" >&2
  echo "published: ${published_hash}" >&2
  echo "rebuilt:   ${rebuilt_hash}" >&2
  exit 1
fi
echo "PASS rebuild: lnbridge SHA-256 ${rebuilt_hash}"
