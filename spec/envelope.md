# `.lnx` envelope

> **Status: container version 1 and export payload versions 1 and 2, unchanged from `ln-connector`.**
> Bridge writes the same files, so the phone's decoder stays as it is. This text restates the frozen
> specification; the vectors in [`vectors/inherited/`](vectors/inherited/) are copied from `ln-connector`
> byte for byte. Bridge adds only its own size limits ([`outbox.md`](outbox.md), section 2).

Any incompatible change to this document, the fixed header, or the published vectors requires a
new container or schema version. Decoders reject unknown values; they never negotiate or downgrade.

## 1. Cryptographic suite

v1 uses:

- HPKE RFC 9180 Base mode;
- KEM `0x0010`: DHKEM(P-256, HKDF-SHA256);
- KDF `0x0001`: HKDF-SHA256;
- AEAD `0x0002`: AES-256-GCM;
- HPKE `info`: the seven ASCII bytes `lnx-v1`;
- Ed25519 signatures; and
- SHA-256 key identifiers.

The Go implementation pins `github.com/cloudflare/circl` v1.6.3, which supports the repository's
Go 1.27.4 minimum. The recipient P-256 public key and HPKE encapsulated key are SEC 1 uncompressed
points: `0x04 || X || Y`, exactly 65 bytes. Ed25519 public keys are exactly 32 raw bytes.

`recipient_key_id = SHA-256(recipient_public_key_bytes)` and
`signing_key_id = SHA-256(ed25519_public_key_bytes)`.

## 2. Fixed header

All integers are unsigned big-endian. UUIDs are the 16 raw bytes represented elsewhere as the
canonical lowercase hyphenated text form. The header is exactly 150 bytes.

| Offset | Size | Field | v1 value/rule |
|---:|---:|---|---|
| 0 | 8 | `magic` | ASCII `LNIMPORT` |
| 8 | 2 | `container_version` | `1` |
| 10 | 2 | `schema_version` | `1` |
| 12 | 2 | `flags` | `0`; every unknown bit rejects |
| 14 | 2 | `kem_id` | `0x0010` |
| 16 | 2 | `kdf_id` | `0x0001` |
| 18 | 2 | `aead_id` | `0x0002` |
| 20 | 16 | `connector_id` | non-zero raw UUID |
| 36 | 32 | `recipient_key_id` | non-zero SHA-256 digest |
| 68 | 32 | `signing_key_id` | non-zero SHA-256 digest |
| 100 | 16 | `export_id` | non-zero raw UUID |
| 116 | 8 | `created_at` | Unix epoch seconds |
| 124 | 8 | `expires_at` | Unix epoch seconds; must be `>= created_at` |
| 132 | 8 | `payload_size` | decrypted byte count, at most `64 MiB - 16` |
| 140 | 2 | `enc_len` | exactly `65` |
| 142 | 8 | `ct_len` | exactly `payload_size + 16`, at most `64 MiB` |

No header-length field, CBOR object, variable metadata map, or duplicated header representation
exists in v1.

## 3. Complete byte layout

```text
fixed_header[150]
enc[65]
ciphertext[ct_len]
signature[64]
```

The Ed25519 signature input is the exact concatenation
`fixed_header || enc || ciphertext`. The HPKE seal/open associated data is the exact 150-byte fixed
header. The signature is verified before HPKE setup or decryption.

The total file size must equal `150 + 65 + ct_len + 64` exactly. Checked arithmetic is performed
before converting lengths, allocating variable storage, or slicing `enc`, ciphertext, or signature.
Trailing bytes and every truncation reject.

## 4. Plaintext binding

The decrypted bytes are UTF-8 JSON governed by `export-schema.json`. Before the payload can leave
the crypto boundary:

1. the actual plaintext length must equal `payload_size`;
2. the top-level JSON value must be one object with no duplicate top-level names or trailing value;
3. `schema_version` must be integer `1` or `2`. Payload version 2 travels under the same version 1
   header. Any other value rejects;
4. `export_id` must exactly equal the canonical UUID encoded in the header; and
5. `created_at` must exactly equal the header timestamp formatted as UTC RFC 3339 at whole-second
   precision: `YYYY-MM-DDTHH:MM:SSZ`.

The complete export-schema and transaction-digest validation runs before preview or persistence.

## 5. Validation order

An implementation must preserve this fail-closed order:

1. Require at least 150 bytes.
2. Validate magic, versions, flags, and algorithm identifiers.
3. Decode fixed-width fields and reject zero identifiers, impossible timestamps, unsupported
   lengths, and the 64 MiB cap.
4. Prove the exact total length with checked arithmetic.
5. Match the locally expected connector ID.
6. Derive and match `signing_key_id` from the pinned Ed25519 public key.
7. Derive and match `recipient_key_id` from the local recipient private key's public key.
8. Verify the Ed25519 signature over every preceding byte.
9. HPKE-open the ciphertext using `info = "lnx-v1"` and the fixed header as AAD.
10. Validate plaintext length and the JSON/header bindings in §4.

Expiry is advisory after all authenticity checks: a valid envelope whose `expires_at` is before the
current time returns an explicit soft warning rather than becoming unauthenticated data.

## 6. Published vectors

- `vectors/inherited/envelope-valid.json` contains fixed test-only recipient and signing material plus every
  intermediate byte string and the final envelope.
- `vectors/inherited/envelope-malformed.json` contains truncations at all fixed-field boundaries, size and
  arithmetic failures, unknown identifiers, zero IDs, impossible timestamps, header/ciphertext/
  signature tampering, wrong pinned keys and connector, payload/header mismatch, and trailing data.
- `vectors/inherited/export-v2.json` contains complete payloads of versions 1 and 2 and the payloads that
  must be refused.
- `vectors/inherited/source-content.json` contains the source-content digest's encoding and known answers.

The private values in these files are public test fixtures and must never be used in production.
They are not generated in this repository: a change to them is a change to `.lnx` itself.
