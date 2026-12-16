# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

ARG VERSION=dev
ARG REVISION=unknown
ARG CREATED=1970-01-01T00:00:00Z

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

# The build stage compiles the single lnbridge binary. Release builds use libsqlite3 only; test
# images pass --build-arg BUILD_TAGS=libsqlite3,fakebank.
FROM native AS build
ARG BUILD_TAGS=libsqlite3
ARG TARGETOS
ARG TARGETARCH
# A release passes its tag (v1.2.3) and the binary reports 1.2.3; any other build keeps the
# development name in internal/version.
ARG VERSION

WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    ldflags="" \
    && if [ "${VERSION}" != dev ]; then \
         ldflags="-X github.com/ierdnaikme/ledgernode-bridge/internal/version.Bridge=${VERSION#v}"; \
       fi \
    && CGO_ENABLED=1 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -tags "${BUILD_TAGS}" -trimpath -ldflags "${ldflags}" -o /out/lnbridge ./cmd/lnbridge \
    && chmod 0111 /out/lnbridge \
    && mkdir -p /out/data /out/identity \
    && chmod 0700 /out/data /out/identity

# The licences that travel with the binary. The collector stops the build if a linked Go module has
# no licence text, so a new dependency can't ship without one.
COPY scripts/collect-go-licenses.sh ./scripts/
COPY THIRD_PARTY_NOTICES.md LICENSE /out/notices/
COPY licenses/ /out/notices/licenses/
RUN --mount=type=cache,target=/go/pkg/mod \
    cp /usr/local/go/LICENSE "/out/notices/licenses/Go-$(go env GOVERSION | sed 's/^go//')-LICENSE.txt" \
    && bash ./scripts/collect-go-licenses.sh /out/notices/go-modules

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:532c7a94f9e96ba9db75eb9388f4227751131c7cb0a411d1a8521af4096135de AS runtime

ARG VERSION
ARG REVISION
ARG CREATED

LABEL org.opencontainers.image.title="LedgerNode Bridge" \
      org.opencontainers.image.description="Self-hosted bank bridge for LedgerNode" \
      org.opencontainers.image.url="https://github.com/ierdnaikme/ledgernode-bridge" \
      org.opencontainers.image.source="https://github.com/ierdnaikme/ledgernode-bridge" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version=$VERSION \
      org.opencontainers.image.revision=$REVISION \
      org.opencontainers.image.created=$CREATED

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build --chown=65532:65532 /out/data /data
COPY --from=build --chown=65532:65532 /out/identity /identity
COPY --from=build /out/notices/ /usr/share/doc/lnbridge/
COPY --from=build --chmod=0111 /out/lnbridge /usr/local/bin/lnbridge

USER 65532:65532
VOLUME ["/data", "/identity"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/lnbridge", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/lnbridge"]
CMD ["serve"]
