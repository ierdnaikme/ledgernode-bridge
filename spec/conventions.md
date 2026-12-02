# Conventions

> **Status: version 1, draft for review, with the vectors in [`vectors/`](vectors/).** Every other document in
> this folder uses the rules below and does not repeat them.

## 1. Terms

| Term | Meaning |
|---|---|
| Bridge | One installation of LedgerNode Bridge: one container, one vault, at most one paired phone |
| Installation id | `connector_id`, a UUID made at `lnbridge setup`. It never changes, also not when the root key does |
| Front process | The always-on process. It serves the phone API and holds no vault key, passphrase, bank key or transaction |
| Vault process | A short-lived process that front starts on demand. Only it opens the vault, reads a passphrase or talks to a bank |
| Vault | The encrypted database (SQLCipher) and the gate beside it. *Open* means a vault process holds the root key |
| Phone | The LedgerNode iPhone app, paired with one Bridge |
| Pairing | One phone's enrollment. It has a `recipient_id`, a device token, a device unlock slot and a signing key |
| Slot | One way to open the vault: `device`, `passphrase` or `recovery`. Each wraps the same root key |
| Bridge key | Ed25519. A plain file in `/identity`. Signs pairing answers and challenges; decrypts nothing |
| Bank-data key | Ed25519, kept in the vault. Signs `.lnx` files and manifests |
| Delivery | Batches 1 to N cut from one database state for one phone |
| Batch | One `.lnx` file of a delivery, named by its `export_id` |

The phone pins the bridge key from the QR and the bank-data key from the signed pairing answer. Both are
pinned for the life of the pairing.

## 2. Values

- **Binary values** are unpadded base64url (RFC 4648, section 5) and must be canonical: a reader decodes,
  encodes again and compares, so padding, a `+` or `/`, and unused trailing bits are refused.
- **UUIDs** are lowercase canonical text, 36 characters with hyphens. The all-zero UUID is refused. Where a
  byte string is needed, the UUID is its 16 raw bytes.
- **P-256 public keys** are 65-byte uncompressed SEC 1 points (`0x04 || X || Y`), 87 characters of base64url,
  and must lie on the curve.
- **Ed25519 public keys** are 32 raw bytes, 43 characters of base64url.
- **Times** are whole-second UTC in the form `2026-12-02T12:00:00Z` and must re-encode to the same text.
- **Integers** are JSON numbers without sign, fraction or exponent, from 0 to 2^53 − 1. Inherited documents
  that allow the full unsigned 64-bit range say so.
- **Digests** are SHA-256. A key id is the SHA-256 of a public key's bytes.
- **Text values** are *plain text*: printable ASCII, 0x20 to 0x7E, without `"` and `\`. No Bridge document
  ever needs an escape.

## 3. Canonical JSON

Every document that Bridge or the phone writes is canonical:

- one JSON object, without white space outside strings;
- object members in byte order of their names, at every level;
- strings of plain text only;
- integers in minimal decimal form; `null`, `true` and `false` as usual.

A reader decodes the bytes, encodes what it decoded canonically, and refuses the document unless the two
are identical. That one comparison refuses white space, another member order, a duplicate member, an
escape, non-ASCII text, a fraction, an exponent, a leading zero and trailing data. A reader also checks the
exact member set: a missing or an extra member refuses the document.

Two documents inherited from `ln-unseal` version 1, the unlock challenge and the unlock request, keep the
member order that version froze ([`unlock.md`](unlock.md)). For them a reader re-encodes in that fixed order
instead of sorting.

## 4. Framing

`frame(x) = uint32_be(len(x)) || x`. Text is framed as its ASCII bytes. A framed sequence is the
concatenation of framed values, so no two different sequences give the same bytes.

## 5. Signed documents

The pairing answer, the unlock challenge and the outbox manifest are *signed documents*:

```text
inner     = canonical JSON with "kind" and "v": 1
signature = Ed25519(key, ASCII("LNBRIDGE-SIGNED-v1") || inner)
document  = {"body":"<base64url(inner)>","signature":"<base64url(signature)>"}
```

| `kind` | Signed with | Defined in |
|---|---|---|
| `pair_answer` | bridge key | [`pairing.md`](pairing.md) |
| `challenge` | bridge key | [`unlock.md`](unlock.md) |
| `manifest` | bank-data key | [`outbox.md`](outbox.md) |

A reader runs these checks in order and stops at the first that fails:

1. The document is at most 128 KiB, canonical, and has exactly `body` and `signature`. `body` decodes to at
   least one byte. Otherwise `signed.malformed`.
2. `signature` decodes to exactly 64 bytes and verifies with the pinned key over the domain string and
   `body`'s bytes. Otherwise `signed.bad_signature`.
3. The inner document is canonical. Otherwise `signed.malformed`.
4. Its `kind` is the one expected and `v` is 1. Otherwise `signed.wrong_kind`.

Nothing inside the body is read before step 2 passes. The domain string keeps a signed document from ever
being read as a `.lnx` signature, which covers other bytes with the same key type.

## 6. The phone's signatures

The phone signs every request that changes something with its signing key, a P-256 key in the Secure
Enclave that needs no Face ID. The signed message is:

```text
ASCII("LNBRIDGE-PHONE-SIG-v1")
|| frame(op) || frame(connector_id) || frame(recipient_id) || frame(idempotency_key)
|| frame(SHA-256(body))
```

| `op` | Route | `idempotency_key` |
|---|---|---|
| `sync` | `POST /v1/sync` | the request's `Idempotency-Key` |
| `ack` | `POST /v1/outbox/{export_id}/ack` | empty |
| `reject` | `POST /v1/outbox/{export_id}/reject` | empty |

The ids are the pairing's own, as text. `body` is the exact request body. The signature is ECDSA P-256 with
SHA-256, sent as exactly 64 raw bytes `r || s` (big-endian, 32 bytes each) in base64url, in the
`X-LNB-Signature` header ([`api.md`](api.md)). A DER signature is refused. A verifier accepts both `s` and
`n − s`, because CryptoKit does not promise low-S signatures; the vectors include the high-S form.

## 7. Domain strings

New in Bridge:

| String | Used for |
|---|---|
| `LNBRIDGE-PAIR-CONFIRM-v1` | pairing confirmation MAC |
| `LNBRIDGE-SIGNED-v1` | signed documents |
| `LNBRIDGE-PHONE-SIG-v1` | the phone's request signatures |
| `LNBRIDGE-RECOVERY-CHECK-v1` | recovery code checksum |

Inherited unchanged from `ln-pair` version 2, `ln-unseal` version 1 and `.lnx` version 1:
`LNPAIR-UNLOCK-ENROLLMENT-AAD-v1`, `ln-pair-unlock-enrollment-v1`, `LN-ROOT-SLOT-SALT-v1`,
`ln-root-slot-seed-v1`, `ln-root-slot-wrapper-v1`, `LN-ROOT-WRAPPER-AAD-v1`, `LN-STATE-DB-SALT-v1`,
`ln-state-db-v1`, `LN-UNSEAL-AAD-v1`, `ln-unseal-request-v1` and `lnx-v1`.

## 8. Public-key encryption

Every sealed value uses one suite: RFC 9180 HPKE Base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and
AES-256-GCM, with the `info` string its document names. The Go reference pins
`github.com/cloudflare/circl` v1.6.3; CryptoKit's `HPKE.Ciphersuite.P256_SHA256_AES_GCM_256` is the same
suite.

## 9. Error names

Each reader in these documents reports a named error, such as `pair.bad_origin` or `challenge.expired`.
The names are for the test vectors and for logs; only the HTTP error codes in [`api.md`](api.md) travel on
the wire. An implementation may group them in what it shows a person, but it must refuse exactly where the
vectors refuse.

## 10. Versions

A change to any byte that these documents define needs a new version of the document or protocol it
belongs to, and new vectors. Readers refuse a version they do not know; nobody negotiates or downgrades.
