# Contributing

The project is at an early stage, so please open an issue before you start a large change.

By contributing, you agree that your contribution is released under the [MIT License](LICENSE).

## Set up

You need the Go version in [go.mod](go.mod) or newer, and
[golangci-lint](https://golangci-lint.run) v2.15.0. After cloning, turn on the commit check once:

```bash
git config core.hooksPath .githooks
```

Bridge links a pinned SQLCipher, built from source into `third_party/` (ignored by Git). Build it
once, then load its environment in each shell before any Go command:

```bash
scripts/build-sqlcipher.sh
eval "$(scripts/sqlcipher-env.sh)"
```

Without it the build stops on purpose rather than link a plaintext SQLite. Some tests run only on
Linux; `scripts/test-linux.sh` runs the tests in Docker.

Before you open a pull request, these must pass:

```bash
gofmt -l .
go vet ./...
go test -race ./...
golangci-lint run ./...
scripts/check-public-tree.sh
```

The fake bank and every test-only switch exist only with the build tag `fakebank`, so CI also vets and
tests that build:

```bash
go vet -tags libsqlite3,fakebank ./...
go test -race -tags libsqlite3,fakebank ./...
```

`scripts/crashcheck.sh` stops every vault operation at every fault point with a kill, an I/O error and
a full disk, in Docker on Linux, and `scripts/test-isolation.sh` checks, in Docker, that front can't
read the vault process's memory. CI runs both when relevant code changes on `main` (and on manual
dispatch); run them yourself after changing how the vault writes files or how either process starts.

## What must never be committed

- Keys, tokens, passphrases, `.env` files, databases, backups or `.lnx` files.
- Real bank data, even in a test. Invent the names, IBANs, amounts and references in fixtures.
- Personal details such as home-directory paths, hostnames or tailnet names. Use `example.com` and
  `bridge.example.ts.net` in examples.
- Plans, reviews and working notes.

`scripts/check-public-tree.sh` catches the common cases, but it cannot recognise real bank data. That
part is up to you and the reviewer.

## Where documents go

| Place | Contents | In Git |
|---|---|---|
| `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `AGENTS.md` | project information | yes |
| `docs/guide/` | guides for people who run Bridge | yes |
| `spec/` | protocol specification and test vectors | yes |
| anything else in `docs/` | plans, designs and notes | no, ignored on purpose |

Public documents, code comments and commit messages must make sense without the ignored notes, so do
not refer to them or use their numbering.

## Changes we will not accept

Anything that creates a hosted Bridge or relay, or that sends bank data or credentials to a third
party the user did not choose.
