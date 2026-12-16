# Architecture

This is a map of the code for people who change it. The protocol itself is in [`spec/`](spec/README.md).
**Where this file or the code disagrees with `spec/`, the spec wins**: it fixes every byte, route, limit,
error code, file and order of checks. This file fixes only how the code is arranged.

## Two processes

Bridge is one binary, `lnbridge`, started without a shell.

- **Front** (`lnbridge serve`) is the container's entrypoint and never stops. It serves the phone API,
  stores job records, acknowledgements and rejects, and serves batches from the outbox. It holds no vault
  key, passphrase, bank key or transaction. It reads only the gate, the pointer, the manifest and the
  revoke markers.
- **The vault process** (`lnbridge vault`) is started by front on demand, one at a time, through a
  socketpair. Its program file has mode 0111 and it makes itself undumpable before it touches a secret, so
  front, which runs as the same user, cannot read its memory. Only it opens the vault, reads a passphrase or
  talks to a bank. It exits as soon as its work ends: it asks front first, and front lets it go only when
  no request is on its way to it, so a request that races the end is answered by the next process.

Front hands admin-page connections (ports 8788 and 8789) and terminal-command connections to the vault
process unread, as file descriptors. Until `lnbridge setup` has made a vault, front answers every admin
connection itself with one fixed page that says how to set Bridge up, and starts no vault process for it.
The pairing secret lives only in the vault process that runs `lnbridge pair`: front passes each pairing
request to it over the link, and knows only whether a pairing is open, so it reads no pairing body while
none is.
The bank callbacks arrive on 8787: front answers the browser at once with one constant page and passes
the state and code to the vault process over the link, without starting one, and logs neither. Only a
running vault process whose open admin session started the authorization holds the state; it finishes
the provider's side in the background.
Front keeps every limit's count (`internal/limits`), including the
failed admin sign-ins that the vault process reports and asks about over the link, since a vault process
forgets everything when it exits. Front also records the last ingress request time per port (`8787`, `8788`)
and serves it read-only on `status.sock` in the control directory. `status`, `revoke-phone`, `backup` and
`healthcheck` need no key and run in the terminal command's own process; `backup` coordinates with an open
vault through an exclusive `flock` on `/data/vault/.lock`.

Every other subcommand of `lnbridge` is a terminal command that talks to the running container through a
control socket.

## Two volumes

| Mount | Holds |
|---|---|
| `/data` | the vault (generations, pointer, gate, SQLCipher database), the outbox, job records |
| `/identity` | the bridge key, the revoke markers, the open mark; never in a backup |

`spec/storage.md` gives every path and the order in which each file is written.

The gate is stored as canonical JSON (`spec/conventions.md`, section 3) with a `format` member. The spec
fixes what the gate holds, not its encoding; this is the encoding Bridge chose.

## Packages

| Package | Holds | Spec |
|---|---|---|
| `cmd/lnbridge` | entrypoint: `serve`, `vault`, the terminal commands | operations.md 3, 4 |
| `internal/wire` | canonical values and JSON, framing, signed documents, the phone's signature | conventions.md |
| `internal/proto/pair` | QR, confirmation MAC, request, answer, enrollment | pairing.md |
| `internal/proto/unlock` | slots, Argon2id, wrapper, storage key, recovery code, passphrases, challenge, sealed request | unlock.md |
| `internal/proto/outbox` | manifest, acknowledgement and reject bodies, front's statement table | outbox.md |
| `internal/proto/api` | job vocabulary, status and error bodies | api.md 3, 5 |
| `internal/envelope` | the `.lnx` file | envelope.md |
| `internal/sqlcipher` | SQLCipher binding and the settings every open sets | storage.md 1 |
| `internal/durable` | write, fsync, rename, directory sync; room on disk; fault points for tests | storage.md 1 |
| `internal/vaultfs` | volumes, pointer, generations, open mark, checksum file | storage.md 1, 6 |
| `internal/gate` | the gate's file format, front's reader, the vault's writer | storage.md 2 |
| `internal/markers` | revoke markers and `revoke-phone` | storage.md 4 |
| `internal/state` | schema and migrations | storage.md, outbox.md |
| `internal/vault` | setup, the open sequence, rotation, slot changes, accept-copy, rollback | storage.md 3, 5, 7 |
| `internal/banking`, `fetch`, `export`, `eb`, `gocardless` | bank libraries: connections, fetch, the two providers' clients; the Enable Banking key is made in the vault | |
| `internal/providers` | the providers' services built on an open vault's database, for the admin page and a sync | |
| `internal/fakebank` | a fake transaction source for tests (build tag `fakebank`) | |
| `internal/ebfake`, `internal/gcfake` | local fakes of Enable Banking's and GoCardless's APIs, for tests; no test calls a real provider | |
| `internal/outbox` | deliveries: cut, context rows, files, manifest, statements, rejects, repair | outbox.md |
| `internal/link` | front and vault process messages, file-descriptor passing, the bank callback message | api.md 7 |
| `internal/vaultproc` | the vault process's life: waiting, work, joining, exit; its message loop, and front's supervisor of it | operations.md 3 |
| `internal/front` | the always-on HTTP server: request rules, phone authentication, the sync routes, the bank callbacks' constant page, handover of connections | api.md |
| `internal/jobs` | front's job records in `/data/jobs/` | unlock.md 9 |
| `internal/limits` | per-client and per-token limits | api.md 6 |
| `internal/control` | control socket, status socket (`status.sock`), framed terminal protocol, how a command runs in the vault process | operations.md 4, 6 |
| `internal/commands` | terminal commands in the vault process: `setup`, `pair`, `gocardless`, `rotate`, `recovery-code`, `reset-passphrase`, `rollback`, `accept-copy`, `reset` | operations.md 4 |
| `internal/pairing` | the vault process's pairing window: the secret, the request's checks, the hand-off to `pair` | pairing.md 1, 5 |
| `internal/adminweb` | admin sign-in page, `__Host-` sessions, bound CSRF, `Origin` checks, and the signed-in pages: status, Enable Banking, GoCardless, banks, phone, outbox, settings. A page opens the vault with the session's derived credential for one action; a session holds the bank authorizations it started | api.md 1, 6, 7; operations.md 3, 6 |
| `internal/statusreport` | what `lnbridge status` and the status page show, read without a key | operations.md 6 |
| `internal/qrterm` | the QR drawn in a terminal | operations.md 4 |
| `internal/cmd/fakephone` | a Go fake phone and soak driver for end-to-end tests | |
| `internal/ptytest` | pseudo-terminals for tests that type at a command as a person would | |
| `internal/gatetest`, `internal/phonetest` | an installation on disk with a paired phone, and a fake phone built on `internal/specvec`, for tests | |
| `internal/cmd/crashcheck` | kill, I/O-error, full-disk and power-cut harness | storage.md 8 |
| `internal/specvec`, `internal/cmd/vectorgen` | the reference code that generates `spec/vectors/` | |

## Deployment

`deploy/compose.yaml` runs the core, which has no profile and always runs, and one ingress chosen by
`COMPOSE_PROFILES`: `tailscale` (Serve, configured by the `x-serve-config` block in the compose file itself), `cloudflare` (`cloudflared`)
or `caddy` (`deploy/caddy/Caddyfile`). They share one private network; only Caddy publishes host ports.
`deploy/compose.release.yaml` is the same file with the core's source build replaced by the published image,
pinned by tag and digest. `deploy/compose.loopback.yaml` adds the SSH-tunnel port to either. `deploy/compose_test.go` parses these files and checks
every rule of `spec/operations.md` 1 and 5 on both files, each with a change that must fail it, and that the
release file differs from `compose.yaml` only in the core's image. The files named `compose.test*.yaml` are
overlays for tests only.

| Script | Does |
|---|---|
| `scripts/check-host.sh` | checks an installation's `.env`, Docker, swap and the running containers; never prints a token |
| `scripts/test-ingress.sh` | Caddy's reading of the Caddyfile, the SSH-tunnel port, and Caddy's log after failed callbacks |
| `scripts/e2e.sh [--profile caddy]` | the end-to-end failure scenarios, beside the core or through Caddy |
| `scripts/owner-run.sh` | a profile with its real ingress, the fake bank and the fake phone, on an owner's machine |
| `scripts/test-compose.sh [--release]` | setup, pairing and syncs through the test compose file, or through the release file with a release build |
| `scripts/verify-image.sh [--rebuild]` | checks a published image's signature, native SBOM, platforms, provenance and SBOM; rebuilds and compares the binary |
| `scripts/test-verify-image.sh` | `verify-image.sh` against images signed with a local key in a local registry, signed and not |
| `scripts/test-release-packaging.sh` | the release workflow's dry run on this machine: everything but pushing and signing |

## Release

A version tag, pushed on its own, starts `.github/workflows/release.yml`, and nothing else does. It runs
`govulncheck` with the toolchain `go.mod` pins, collects the licences and scans the native SBOM
(`scripts/native-sbom.sh`); then it builds the image for `linux/amd64` and `linux/arm64`, each on a runner of its own
architecture with no emulation, with provenance and an SBOM. A third job joins the two under the tag in
`ghcr.io/ierdnaikme/ledgernode-bridge`, signs the digest with cosign keyless (the certificate names the
workflow at the tag), attests the native SBOM, runs `verify-image.sh` and prints the digest. A last job
rebuilds each platform's binary on a clean host of that platform and compares it. There are no GitHub Releases. The image
carries `THIRD_PARTY_NOTICES.md` and every licence in `/usr/share/doc/lnbridge/`;
`scripts/collect-go-licenses.sh` stops the image build if a linked module has none.

`docs/guide/` is for people who run Bridge; a test checks that every command it names exists.

## Two implementations of the protocol

`internal/specvec` is the reference code that writes the test vectors. The program never imports it: the
production packages under `internal/proto` and `internal/wire` are written separately and must pass the
same vector files. Test tools, such as the fake phone, may use it. Two implementations that agree on the
same files is what the vectors are for.

A change to the spec changes `internal/specvec`, then `go run ./internal/cmd/vectorgen` rewrites the
vector files, and both go in the same commit.

## Test-only code

The fake bank and every switch that exists only for tests compile only with the build tag `fakebank`. The
release image is built without it, and a test checks that the release binary contains none of it.
