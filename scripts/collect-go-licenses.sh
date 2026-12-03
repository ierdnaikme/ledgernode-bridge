#!/usr/bin/env bash
# Copies the licence texts of every Go module linked into the release binary.
#
# Usage: scripts/collect-go-licenses.sh OUTPUT_DIRECTORY [PACKAGE]
#
# Each module's files go to OUTPUT_DIRECTORY/<module>@<version>/, and MODULES.txt lists the modules.
# The script fails if a linked module has no licence, copying or notice file at its root, so a new
# dependency can't leave its text out of the image.
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "usage: scripts/collect-go-licenses.sh OUTPUT_DIRECTORY [PACKAGE]" >&2
  exit 2
fi

output_directory="$1"
release_package="${2:-./cmd/lnbridge}"
repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

mkdir -p "${output_directory}"
manifest="${output_directory}/MODULES.txt"
: >"${manifest}"

# The release build's tags: the fake bank and the test switches are never in it.
modules="$(
  cd "${repository_root}"
  go list -tags libsqlite3 -deps \
    -f '{{with .Module}}{{if not .Main}}{{.Path}}{{"\t"}}{{.Version}}{{"\t"}}{{.Dir}}{{end}}{{end}}' \
    "${release_package}" | LC_ALL=C sort -u
)"

while IFS=$'\t' read -r module_path module_version module_directory; do
  [[ -n "${module_path}" ]] || continue
  if [[ -z "${module_version}" || -z "${module_directory}" || ! -d "${module_directory}" ]]; then
    echo "cannot find the linked module ${module_path}@${module_version}" >&2
    exit 1
  fi
  case "${module_path}" in
    /* | .* | */../* | */..)
      echo "unsafe module path: ${module_path}" >&2
      exit 1
      ;;
  esac

  destination="${output_directory}/${module_path}@${module_version}"
  mkdir -p "${destination}"
  found=false
  while IFS= read -r notice; do
    [[ -n "${notice}" ]] || continue
    cp "${notice}" "${destination}/$(basename "${notice}")"
    found=true
  done < <(
    find "${module_directory}" -maxdepth 1 -type f \
      \( -iname 'license*' -o -iname 'licence*' -o -iname 'copying*' -o -iname 'notice*' -o -iname 'patents*' \) \
      -print | LC_ALL=C sort
  )
  if [[ "${found}" != true ]]; then
    echo "linked module has no licence or notice at its root: ${module_path}@${module_version}" >&2
    exit 1
  fi
  printf '%s@%s\n' "${module_path}" "${module_version}" >>"${manifest}"
done <<<"${modules}"

if [[ ! -s "${manifest}" ]]; then
  echo "${release_package} links no external Go module, which can't be right" >&2
  exit 1
fi

echo "collected the licences of $(wc -l <"${manifest}" | tr -d ' ') linked Go modules in ${output_directory}"
