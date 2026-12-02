# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# Bridge links SQLCipher and OpenSSL statically, so the build runs on the target platform rather
# than cross-compiling: a cgo build needs a matching native toolchain.
FROM golang:1.27.4-bookworm@sha256:4fa7c968ba93f1635670522dbb01a2c78150443e1385746924566079f36570ea AS native

WORKDIR /src
COPY scripts/sqlcipher-pins.env scripts/build-sqlcipher.sh ./scripts/
COPY licenses/OpenSSL-3.5.7-LICENSE.txt ./licenses/
RUN --mount=type=cache,target=/root/.cache/sqlcipher-src,sharing=locked \
    SQLCIPHER_BUILD_DIR=/root/.cache/sqlcipher-src ./scripts/build-sqlcipher.sh /sysroot

ENV CGO_ENABLED=1 \
    CGO_CFLAGS="-I/sysroot/include" \
    CGO_LDFLAGS="-L/sysroot/lib -lsqlite3 -lcrypto -lm -ldl -lpthread"

# The test stage runs the Go tests on Linux with the native library. scripts/test-linux.sh uses it;
# some tests (temporary files, process memory, crash points) run only on Linux.
FROM native AS test
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
