# Unlock

> **Status: version 1, draft for review, with [`vectors/unlock-v1.json`](vectors/unlock-v1.json) and
> [`vectors/sync-v1.json`](vectors/sync-v1.json).** [`conventions.md`](conventions.md) defines the encodings.

The vault opens in a vault process, and only for one of three secrets: the phone's device unlock credential,
sent sealed for a sync after Face ID; the owner's passphrase; or the recovery code. This document defines the
slots each of them opens, the root wrapper and storage key, the printed codes, and the challenge and request
of a sync. It reuses `ln-unseal` version 1 wherever that is enough, and says where it differs.

## 1. Secrets

| Secret | Size | Held by |
|---|---|---|
| Root key | 32 bytes | vault process memory only; wrapped once for each slot |
| Device unlock credential | 32 bytes | the phone's Keychain, behind Face ID |
| Passphrase | 16 to 128 bytes | the owner; Bridge keeps only its slot |
| Recovery code | 32 bytes | the owner, printed; optional |
| Device token | 32 bytes | the phone; Bridge keeps only its SHA-256 |
| Challenge key | P-256 | vault process memory, one per challenge, at most 90 seconds |

No secret is derived from another. Bridge stores slot public keys, wrappers and digests, never a credential,
a slot private key or the root key.

## 2. Slots

Each slot is a P-256 key pair derived from a 32-byte credential, exactly as `ln-unseal` version 1 derives it,
with a third kind added:

```text
salt = SHA-256(ASCII("LN-ROOT-SLOT-SALT-v1") || raw connector_id)
info = frame(ASCII("ln-root-slot-seed-v1")) || frame(ASCII(kind)) || frame(raw slot_id)
seed = HKDF-SHA256(ikm = credential, salt, info, length 32)
(public, private) = DHKEM(P-256, HKDF-SHA256).DeriveKeyPair(seed)
```

| `kind` | Credential | How many |
|---|---|---|
| `device` | the device unlock credential from pairing | one, for the paired phone |
| `passphrase` | Argon2id of the passphrase (section 3) | exactly one |
| `recovery` | the key in the recovery code (section 5) | none or one |

An all-zero credential, an all-zero UUID and any other kind are refused before derivation. Because slots are
key pairs, Bridge can wrap a new root for every slot without asking for any of the secrets.

## 3. Passphrase slot

```text
credential = Argon2id(password = passphrase bytes, salt = 16 random bytes,
                      memory, passes, parallelism, version 0x13, output 32 bytes)
```

| Parameter | Written for a new slot | A reader accepts |
|---|---|---|
| memory | 262,144 KiB (256 MiB) | 8,192 to 1,048,576 KiB |
| passes | 3 | 1 to 16 |
| parallelism | 1 | 1 to 4 |
| salt | 16 random bytes | exactly 16 bytes |

The salt and the parameters are stored in the gate and in the database. Every open compares the two and checks
the bounds before it runs Argon2id, so a changed gate can neither weaken the slot nor make an open take hours
(`slot.argon2_out_of_bounds`). A new salt comes with every new passphrase.

The passphrase is taken as the exact bytes typed. It is never trimmed, folded or normalized.

- **Generated** (the default at `lnbridge setup`): 15 random bytes, read as 24 symbols of the alphabet in
  section 5, in six groups of four joined by hyphens, such as `y7sf-7x7n-yvvz-hyft-zfyf-vzqz`: 120 bits. The
  hyphens are part of the passphrase.
- **Chosen**: 16 to 128 bytes of printable ASCII (0x20 to 0x7E), with no space at either end
  (`passphrase.invalid`). ASCII only, so that nobody needs Unicode normalization to compare what was typed.

## 4. Root wrapper and storage key

Each slot holds one HPKE wrapper of the root key, with `info` `ln-root-slot-wrapper-v1` and this AAD:

```text
frame(ASCII("LN-ROOT-WRAPPER-AAD-v1"))
|| frame(uint32_be(gate_version))       gate_version = 2
|| frame(raw connector_id)
|| frame(recipient identity)            raw recipient_id for a device slot, empty otherwise
|| frame(ASCII(kind))
|| frame(raw slot_id)
|| frame(uint64_be(storage_key_epoch))
```

The AAD is 116 bytes for a device slot, 104 for a passphrase slot and 102 for a recovery slot. The plaintext is
the 32-byte root key, so the encapsulated key is 65 bytes and the ciphertext 48; both lengths are checked before
anything is opened. Bridge's gate version is 2, so no wrapper can be taken for one of `ln-connector`'s, whose
gate version is 1. A wrapper proves only that its writer knew the slot's public key: authority comes from
opening the database and comparing it with the gate ([`storage.md`](storage.md)).

The database key comes from the root, unchanged from `ln-unseal` version 1:

```text
salt = SHA-256(ASCII("LN-STATE-DB-SALT-v1") || raw connector_id)
info = frame(ASCII("ln-state-db-v1")) || frame(uint64_be(storage_key_epoch))
key  = HKDF-SHA256(ikm = root, salt, info, length 32)
```

## 5. Recovery code

The optional recovery code is made and shown only in a terminal (`lnbridge recovery-code`). It is printed as
`lnbrc1-` and 56 symbols in fourteen groups of four:

```text
lnbrc1-kjes-x7x0-m6ha-7955-mtkt-hada-nepa-vbnf-p2rv-5cxm-ppvb-fe5s-qaxg-pze0
```

- The alphabet is Crockford's base32 in lower case: `0123456789abcdefghjkmnpqrstvwxyz`.
- The first 52 symbols are the 32-byte key, most significant bit first. They hold 260 bits; the last four bits
  are zero.
- The last 4 symbols are the first 20 bits of `SHA-256(ASCII("LNBRIDGE-RECOVERY-CHECK-v1") || key)`.

A reader ignores case, spaces, tabs and hyphens, then requires the prefix `lnbrc1` and exactly 56 symbols after
it, in which it reads `o` as `0` and `i` and `l` as `1`. Then: a symbol outside the alphabet, or any of the four
zero bits set, is `recovery.malformed`; a wrong checksum is `recovery.checksum` (compared in constant time); an
all-zero key is `recovery.zero_key`. The checksum catches typing mistakes and adds no strength.

## 6. Unlock challenge

`GET /v1/sync/challenge` answers a signed document of kind `challenge`, signed with the bridge key, whose inner
document is:

```json
{"challenge":"<base64url of the challenge document>","kind":"challenge","v":1}
```

The challenge document is `ln-unseal` version 1's standalone challenge, with its frozen member order and at
most 1024 bytes:

```json
{"unseal_protocol":"ln-unseal","unseal_version":1,"connector_id":"…","recipient_id":"…","unlock_slot_id":"…","storage_key_epoch":5,"boot_id":"…","challenge_id":"…","challenge":"…","unseal_public_key":"…","expires_at":"2026-12-02T12:00:00Z"}
```

What changes in Bridge is who makes it and for how long:

- The vault process makes a new P-256 key for each challenge and keeps it at most 90 seconds. `boot_id` is
  32 random bytes that name that key; `challenge_id` and `challenge` are 32 random bytes each.
- Each phone has at most one current challenge. Every read in its 90 seconds returns the same bytes, so a phone
  whose owner cancelled Face ID gets it again.
- Holding a challenge is not being open: the database stays closed, and the challenge blocks no other sync,
  sign-in or pairing.
- A challenge never keeps a vault process alive. A process that is open for a sync, an admin session or a command
  also serves challenges, and the syncs they approve join it ([`operations.md`](operations.md), section 3). Once that
  work has ended it exits and never goes back to waiting, even if it holds a challenge: otherwise a stolen token
  that polls for challenges would keep secrets in memory. The challenge ends with it, and the phone gets
  `410 challenge_expired` and reads a new one from the next process.
- A new root drops every challenge the process holds ([`storage.md`](storage.md), section 3).

The phone checks, in order, before it asks for Face ID:

1. the signed document, with the pinned bridge key: `signed.*` ([`conventions.md`](conventions.md));
2. the inner document has exactly `challenge`, `kind` and `v`, `challenge` is canonical base64url, and the
   challenge document is in the frozen order with valid values: every binary value canonical and not zero, the
   key on the curve, `expires_at` canonical: `challenge.malformed`;
3. `connector_id`, `recipient_id` and `unlock_slot_id` are its own: `challenge.foreign`;
4. `storage_key_epoch` is not below the highest it has seen: `challenge.older_epoch`;
5. the current time is before `expires_at`: `challenge.expired`.

`storage_key_epoch` may be any unsigned 64-bit integer, as in `ln-unseal` version 1. The phone raises its
highest epoch to the challenge's only when the job of a sync with that challenge reaches a terminal state other
than `failed` with `internal`, `interrupted` or `restored_copy` ([`api.md`](api.md), section 3). Only then has
Bridge opened the database and compared it with the gate, which is what gives the epoch authority (section 4). A
`202` comes earlier, when only a wrapper has opened, and a wrapper proves nothing on its own.

## 7. Unlock request

The phone seals its credential to the challenge key as `ln-unseal` version 1 defines it: HPKE `info`
`ln-unseal-request-v1`, operation `fetch_export`, and the 188-byte AAD:

```text
ASCII("LN-UNSEAL-AAD-v1") || raw connector_id || raw recipient_id || raw unlock_slot_id
|| uint64_be(storage_key_epoch) || raw boot_id || raw challenge_id || raw challenge
|| uint64_be(expires_at as Unix seconds) || ASCII("fetch_export")
```

Bridge takes acknowledgements only through their own signed routes ([`outbox.md`](outbox.md)), so the list in the
plaintext is always empty, and the plaintext is exactly these 109 bytes:

```json
{"v":1,"device_unlock_credential":"<43 characters>","acknowledged_export_ids":[]}
```

The request document is `ln-unseal` version 1's activation request, unchanged, in its frozen order and at most
4096 bytes. The phone sends it inside the sync body:

```json
{"app_version":"1.0.0 (100)","request":"<base64url of the request document>"}
```

`app_version` is 1 to 64 bytes of plain text that names the app's version and build. Bridge compares it for
equality only ([`outbox.md`](outbox.md), section 7). The body is canonical and at most 8 KiB, and the phone signs
it with `op` `sync` and its `Idempotency-Key` ([`conventions.md`](conventions.md), section 6).

## 8. Admission

Front checks, before anything reaches the vault process: the token, the marker of a revoked pairing, the
signature, then the body's form ([`api.md`](api.md)). It then looks for a job record with the same idempotency key
(section 9). Only a request that passes all of that reaches the vault process, which:

1. finds the phone's current challenge by `boot_id` and `challenge_id`, and checks that every cleartext value of
   the request equals the challenge's. A challenge that is gone or replaced, or whose `storage_key_epoch` is no
   longer the gate's, is `410 challenge_expired`, so the phone reads a new one rather than pairing again;
2. opens the ciphertext with the challenge key and checks that the plaintext is exactly the 109-byte form;
3. derives the device slot from the credential and opens the root wrapper.

Only a credential that opens the slot uses the challenge up. Any failure in steps 2 and 3 answers
`401 unauthorized` and counts against the challenge; the fifth ends it. Failures are counted only for requests
that carry the phone's valid signature, so a stolen token alone cannot end the phone's challenge.

The vault process then remembers what the phone approved, one fetch, and runs it once, after front reports that
the job record is stored. Front never tells the vault process what to do, only when.

## 9. Retries and the job record

Before it answers `202`, front stores a job record on disk: the idempotency key, the SHA-256 of the body, the job
id and the job's last state. It keeps the record for a day.

- The same key with the same body returns `202` with the accepted body of the first answer, byte for byte: its
  `state` is `queued`, the state at acceptance, whatever the job's state is now. The phone reads the current state
  from `GET /v1/sync/{job_id}`. An exact retry after a lost answer never fetches twice. This holds for a job that
  failed or was interrupted too; the phone starts a new sync with a new key.
- The same key with another body is `409 idempotency_conflict`.
- A new key while a job runs is `409 bridge_busy`. The phone keeps the idempotency key and the body of its last
  sync until it has seen that job end, so after a lost answer or a restart it sends the same request again and
  gets its job back; it never needs a new key to find a job it started. `bridge_busy` therefore means a rotation,
  a pairing or a job the phone has lost track of: it tries again later.

## 10. Vectors

[`vectors/unlock-v1.json`](vectors/unlock-v1.json): the inherited device-slot known answer from `ln-connector`, device,
passphrase and recovery slots with their salts, info strings, seeds and keys, proof that the kind separates them,
Argon2id at the default cost and at the lowest, the out-of-bounds parameters, the root wrappers of all three kinds
with their AADs and the AAD of the next epoch, two storage keys, the recovery code with five forms that parse and
six that don't, the generated passphrase, and five chosen passphrases that are refused.

[`vectors/sync-v1.json`](vectors/sync-v1.json): the challenge key, document and signed answer, eleven challenges the
phone must refuse, the AAD, plaintext, randomness and ciphertext of the request, five plaintexts that must not
open a slot, the sync body and five bodies Bridge must refuse, and the signed message with the signature in both
forms and five signatures that must not verify.
