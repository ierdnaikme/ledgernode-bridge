#!/usr/bin/env bash
set -euo pipefail

image="lnbridge:release-test"
suffix="$$"
container="lnbridge-test-${suffix}"
data_vol="lnbridge-data-${suffix}"
id_vol="lnbridge-id-${suffix}"

cleanup() {
  docker rm -f "${container}" >/dev/null 2>&1 || true
  docker volume rm "${data_vol}" >/dev/null 2>&1 || true
  docker volume rm "${id_vol}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "Building release image ${image}..."
docker build --tag "${image}" .

# Verify image metadata and defaults.
if [[ "$(docker image inspect --format '{{.Config.User}}' "${image}")" != "65532:65532" ]]; then
  echo "image user is not 65532:65532" >&2
  exit 1
fi
if [[ "$(docker image inspect --format '{{json .Config.Healthcheck.Test}}' "${image}")" != \
  '["CMD","/usr/local/bin/lnbridge","healthcheck"]' ]]; then
  echo "image healthcheck is not exec lnbridge healthcheck" >&2
  exit 1
fi
if [[ "$(docker image inspect --format '{{json .Config.ExposedPorts}}' "${image}")" != "null" ]]; then
  echo "image unexpectedly advertises exposed ports" >&2
  exit 1
fi

# Verify no shell in the image.
if docker run --rm --entrypoint /bin/sh "${image}" -c true >/dev/null 2>&1; then
  echo "image contains /bin/sh" >&2
  exit 1
fi

# Control: healthcheck fails when nothing is listening.
if docker run --rm "${image}" healthcheck >/dev/null 2>&1; then
  echo "healthcheck succeeded with nothing listening" >&2
  exit 1
fi

# Verify binary mode 0111 and absence of fakebank symbols in the release image.
tmp_c="$(docker create "${image}")"
trap 'docker rm -f "${tmp_c}" >/dev/null 2>&1 || true; cleanup' EXIT
mode_line="$(docker export "${tmp_c}" | tar -tvf - usr/local/bin/lnbridge)"
if [[ "${mode_line}" != ---x--x--x* ]]; then
  echo "lnbridge mode is not 0111: ${mode_line}" >&2
  exit 1
fi
if docker export "${tmp_c}" | tar -xOf - usr/local/bin/lnbridge | strings | grep -q 'internal/fakebank'; then
  echo "release binary contains fakebank symbols" >&2
  exit 1
fi
docker rm -f "${tmp_c}" >/dev/null 2>&1 || true

# Start hardened container: read-only root, tmpfs /tmp, dropped caps, no core dumps, equal mem/swap.
docker volume create "${data_vol}" >/dev/null
docker volume create "${id_vol}" >/dev/null
docker run --detach \
  --name "${container}" \
  --read-only \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777 \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --pids-limit 256 \
  --ulimit core=0:0 \
  --memory 1g \
  --memory-swap 1g \
  --volume "${data_vol}:/data" \
  --volume "${id_vol}:/identity" \
  -e LNB_PROFILE=caddy \
  -e LNB_PHONE_HOST=bridge.example.com \
  -e LNB_ADMIN_HOST=bridge-admin.example.com \
  "${image}" >/dev/null

for _ in {1..30}; do
  if docker logs "${container}" 2>&1 | grep -q 'ready, version'; then
    break
  fi
  sleep 1
done
if ! docker logs "${container}" 2>&1 | grep -q 'ready, version'; then
  echo "container did not become ready:" >&2
  docker logs "${container}" >&2
  exit 1
fi

# Verify binary is not readable by user 65532 (no warning logged by serve).
if docker logs "${container}" 2>&1 | grep -q 'can be read by this user'; then
  echo "serve warned that lnbridge is readable by its own user" >&2
  docker logs "${container}" >&2
  exit 1
fi

# Run exec healthcheck and status inside the running container.
docker exec "${container}" /usr/local/bin/lnbridge healthcheck
status_out="$(docker exec "${container}" /usr/local/bin/lnbridge status)"
if [[ "${status_out}" != *"Vault: not set up"* ]] || [[ "${status_out}" != *"Last phone request (8787): none"* ]]; then
  echo "unexpected status output: ${status_out}" >&2
  exit 1
fi

# Wait for Docker's own HEALTHCHECK to report healthy.
for _ in {1..45}; do
  if [[ "$(docker inspect --format '{{.State.Health.Status}}' "${container}")" == "healthy" ]]; then
    break
  fi
  sleep 1
done
if [[ "$(docker inspect --format '{{.State.Health.Status}}' "${container}")" != "healthy" ]]; then
  echo "container did not become healthy to Docker: $(docker inspect --format '{{.State.Health.Status}}' "${container}")" >&2
  exit 1
fi

docker stop --time 15 "${container}" >/dev/null
echo "test-container: ok"
