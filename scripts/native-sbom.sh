#!/usr/bin/env bash
# Writes a CycloneDX SBOM of the native libraries linked into lnbridge.
#
# go.mod, go.sum and the image's own SBOM describe the Go modules. SQLCipher and OpenSSL are built
# from source into a private sysroot, so no package manager records them and no image scanner sees
# them; this file is how they reach the vulnerability scan and the image's attestation.
#
# Usage: scripts/native-sbom.sh [OUTPUT.json]   (standard output without an argument)
set -euo pipefail

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/sqlcipher-pins.env
source "${repository_root}/scripts/sqlcipher-pins.env"

output="${1:--}"

sbom="$(cat <<JSON
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "metadata": {
    "component": {
      "type": "application",
      "name": "lnbridge",
      "description": "LedgerNode Bridge"
    }
  },
  "components": [
    {
      "type": "library",
      "name": "sqlcipher",
      "version": "${SQLCIPHER_VERSION}",
      "description": "SQLCipher Community Edition, statically linked as the encrypted database",
      "purl": "pkg:generic/sqlcipher@${SQLCIPHER_VERSION}",
      "licenses": [{ "license": { "id": "BSD-3-Clause" } }],
      "externalReferences": [
        { "type": "distribution", "url": "${SQLCIPHER_URL}" },
        { "type": "vcs", "url": "https://github.com/sqlcipher/sqlcipher" }
      ],
      "hashes": [{ "alg": "SHA-256", "content": "${SQLCIPHER_SHA256}" }],
      "properties": [
        { "name": "lnbridge:source-tag-object", "value": "${SQLCIPHER_TAG_OBJECT}" },
        { "name": "lnbridge:source-commit", "value": "${SQLCIPHER_COMMIT}" }
      ]
    },
    {
      "type": "library",
      "name": "openssl",
      "version": "${OPENSSL_VERSION}",
      "description": "OpenSSL libcrypto, statically linked as SQLCipher's cryptographic provider",
      "purl": "pkg:generic/openssl@${OPENSSL_VERSION}",
      "licenses": [{ "license": { "id": "Apache-2.0" } }],
      "externalReferences": [
        { "type": "distribution", "url": "${OPENSSL_URL}" },
        { "type": "vcs", "url": "https://github.com/openssl/openssl" }
      ],
      "hashes": [{ "alg": "SHA-256", "content": "${OPENSSL_SHA256}" }]
    }
  ]
}
JSON
)"

if [[ "${output}" == "-" ]]; then
  printf '%s\n' "${sbom}"
else
  printf '%s\n' "${sbom}" >"${output}"
  echo "wrote ${output}" >&2
fi
