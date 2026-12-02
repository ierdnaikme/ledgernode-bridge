# Protocol specification

> **Status: version 1, draft for review, with its test vectors.** It is frozen once accepted. Nothing
> implements it yet except the reference code in `internal/specvec`, which generates the vectors and runs
> every check they publish.

These documents bind Bridge and the LedgerNode iPhone app. They are normative: where code or a guide disagrees,
the documents win, and a change to them needs a new version and new vectors.

| Document | Covers |
|---|---|
| [`conventions.md`](conventions.md) | terms, encodings, canonical JSON, signed documents, the phone's signatures |
| [`pairing.md`](pairing.md) | the terminal QR, the confirmation MAC, the signed pairing answer, the enrollment |
| [`unlock.md`](unlock.md) | slots (device, passphrase, recovery), root wrapper, recovery code, the signed challenge, the sync request |
| [`outbox.md`](outbox.md) | deliveries, batches, the signed manifest, acknowledgements and rejects |
| [`storage.md`](storage.md) | the gate, generations and the pointer, root rotation, revoke markers, torn copies, backup |
| [`api.md`](api.md) | the HTTP routes, job vocabulary, error codes and limits |
| [`threat-boundary.md`](threat-boundary.md) | what Bridge protects, what it doesn't, and what stays visible |
| [`operations.md`](operations.md) | containers, settings, processes, terminal commands, ingress logs |
| [`envelope.md`](envelope.md) | the `.lnx` file, unchanged from `ln-connector` |
| [`export-schema.json`](export-schema.json) | the decrypted payload, unchanged from `ln-connector` |
| [`vectors/`](vectors/) | test vectors for Go and Swift |

## What Bridge keeps from earlier LedgerNode protocols

- `.lnx` container version 1 and payload versions 1 and 2, unchanged.
- From `ln-pair` version 2, the unlock enrollment, unchanged.
- From `ln-unseal` version 1, slot derivation, the storage key, the challenge and request documents and the
  request's encryption, unchanged; a passphrase slot kind is added, and the root wrapper's gate version is 2.

Everything else here is new: the QR and its MAC, signed documents, the phone's request signatures, the
outbox, the recovery code's printed form and the HTTP routes.
