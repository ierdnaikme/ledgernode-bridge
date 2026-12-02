# Test vectors

Every file here is test material: each key, secret and identifier is a public fixture. Never use one outside a
test.

| File | Covers |
|---|---|
| `pairing-v1.json` | [`pairing.md`](../pairing.md): QR, MAC, request, enrollment, signed answer, and what must be refused |
| `unlock-v1.json` | [`unlock.md`](../unlock.md), sections 2 to 5: slots, Argon2id, root wrappers, storage keys, recovery code, passphrases |
| `sync-v1.json` | [`unlock.md`](../unlock.md), sections 6 and 7, and [`api.md`](../api.md): challenge, request, sync body, signature, job vocabulary, error codes |
| `outbox-v1.json` | [`outbox.md`](../outbox.md): manifests, the phone's verdicts, acknowledgements, rejects, front's answers |
| `inherited/` | [`envelope.md`](../envelope.md): `.lnx` and payload vectors, copied from `ln-connector` byte for byte |

## Reading them

- Each file has `format`, `note` and `inputs`. `inputs` holds the fixed keys (as seeds or raw private scalars in hex),
  ids and secrets, so an implementation can rebuild every value itself.
- Byte strings that are not documents, such as AADs, MAC inputs and signed messages, are in hex (`*_hex`). Documents
  are given as their exact text; compare bytes, not parsed values.
- HPKE randomness is fixed (`*_randomness_hex`), so ciphertexts are reproducible with a sender that accepts it. A
  phone that can't fix its randomness checks that the published ciphertext opens and that its own seal opens on the
  other side.
- The phone's signatures are RFC 6979 deterministic in the file. The phone's own are randomized: check that the
  published ones verify and that your own verify with the same code.
- Each list of rejections names the case and the error the reader must report ([`conventions.md`](../conventions.md),
  section 9).
- In `outbox-v1.json`, a phone state's `committed` and `rejected` are batch numbers of `delivery_id`, `0` for none.
  A front case's `manifest` is `null` when no manifest has been written yet, and `stored` lists the statements front
  has stored, each with its `kind` (`ack` or `reject`) and batch `number`.

## Rebuilding

The files are written by the reference code, which runs every reader on every case before it writes:

```bash
go run ./internal/cmd/vectorgen
```

The output is deterministic. `go test ./internal/specvec` fails when a committed file differs from what the generator
writes, and checks the files again with the standard library alone. The iOS tests vendor these files byte for byte.
Commit a change to them together with the change of the document it belongs to.
