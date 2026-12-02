# Pairing

> **Status: `lnbridge-pair` version 1, draft for review, with [`vectors/pairing-v1.json`](vectors/pairing-v1.json).**
> [`conventions.md`](conventions.md) defines the encodings, signed documents and error names used here.

A phone pairs by scanning a QR that only a terminal on the Bridge host shows, and proves it saw the QR with
an HMAC. Bridge answers with a document signed by the key the QR named. Nothing about pairing ever appears on
a web page, so an ingress that relays the phone's traffic, such as a Cloudflare tunnel, never sees the
pairing secret and cannot pair a phone of its own.

## 1. Sequence

1. The owner runs `docker exec -it bridge lnbridge pair` ([`operations.md`](operations.md)). It asks for the
   passphrase without echo, every time, and opens the passphrase slot before it shows anything, so a typo
   shows at once.
2. The vault process makes a 32-byte random pairing secret, keeps it in memory only, and prints the QR and,
   under it, the same text to paste. The secret is good for 10 minutes and one pairing. Ctrl-C ends it.
3. The phone reads the QR or the pasted text (section 2), makes or loads its keys, computes the confirmation
   MAC (section 4) and sends `POST /v1/pair/complete` to the origin from the QR.
4. Bridge checks the request (section 5). Only then does it store the pairing, publish the gate with the new
   device slot, make a new root key (section 9) and close the vault ([`storage.md`](storage.md)).
5. Bridge answers with the signed pairing answer (section 6). The phone checks it, opens the enrollment
   (section 7) and stores the pairing (section 8).

If the answer is lost on the way, the phone cannot finish. The owner runs `pair` again; the new pairing
replaces the one the phone never completed, like any replacement (section 9).

## 2. The QR

The QR and the line under it carry the same canonical document:

```json
{"bridge_key":"<base64url, 32 bytes>","origin":"https://bridge.example.ts.net","pairing_secret":"<base64url, 32 bytes>","protocol":"lnbridge-pair","v":1}
```

| Member | Rule |
|---|---|
| `bridge_key` | Bridge's Ed25519 public key |
| `origin` | the phone API: `https://`, then a lowercase DNS name with at least one dot. No port, path, query, fragment, user information or trailing dot. Each label is 1 to 63 of `a-z`, `0-9` and `-`, not starting or ending with `-`; the name is at most 253 characters |
| `pairing_secret` | 32 random bytes, not all zero |
| `protocol` | `lnbridge-pair` |
| `v` | `1` |

The document is `168 + len(origin)` bytes and at most 331, so the origin is at most 163 characters. At that
size the QR, at medium error correction, fits an 80-column terminal. The other keys and ids come in the signed
answer, which keeps the QR small.

Before it parses pasted text, the phone removes every space, tab, CR and LF, because a terminal wraps the line
when it is copied. The QR text never contains white space, so this changes nothing for a scan. The phone then
checks, in order:

| Check | Error |
|---|---|
| at most 331 bytes | `pair.too_long` |
| canonical, with exactly the five members | `pair.malformed` |
| `protocol` is `lnbridge-pair` and `v` is the integer 1 | `pair.unsupported` |
| `bridge_key` is canonical base64url of 32 bytes | `pair.bad_bridge_key` |
| `origin` follows the rule above | `pair.bad_origin` |
| `pairing_secret` is canonical base64url of 32 bytes, not all zero | `pair.bad_secret` |

## 3. The phone's keys

| Value | Rule |
|---|---|
| `installation_id` | a UUID the app makes once per installation |
| `phone_recipient_public_key` | P-256, in the Secure Enclave. Opens the enrollment and every `.lnx` |
| `phone_signing_public_key` | P-256, in the Secure Enclave, usable without Face ID. Signs sync requests, acknowledgements and rejects |

The two keys must differ. The phone makes a new pair of keys for each pairing.

## 4. Confirmation MAC

The MAC covers the QR's binding values and the phone's, each as a framed sequence. Member order in the JSON
plays no part:

```text
canonical_qr    = frame("1") || frame("lnbridge-pair") || frame(origin) || frame(bridge_key)
canonical_phone = frame("1") || frame("lnbridge-pair") || frame(installation_id)
                  || frame(phone_signing_public_key) || frame(phone_recipient_public_key)
mac_input       = ASCII("LNBRIDGE-PAIR-CONFIRM-v1") || frame(canonical_qr) || frame(canonical_phone)
confirmation_mac = HMAC-SHA256(key = raw pairing secret, mac_input)
```

Keys and the origin are framed as the text the QR and the request carry. The signing key comes before the
recipient key.

## 5. Pairing request

`POST /v1/pair/complete`, `Content-Type: application/json`, no `Authorization`, at most 2048 bytes:

```json
{"confirmation_mac":"<base64url, 32 bytes>","phone":{"installation_id":"…","phone_recipient_public_key":"…","phone_signing_public_key":"…","protocol":"lnbridge-pair","v":1}}
```

While no `lnbridge pair` holds a secret, the route answers `404 pairing_not_open` and reads no body. While one
does, Bridge checks:

| Check | Answer |
|---|---|
| canonical; exact members at both levels; the MAC 32 bytes; `protocol` and `v` as in the QR; a valid UUID and two valid, different P-256 keys | `400 invalid_request` |
| the MAC, recomputed with the secret and the QR's values, compared in constant time | `401 pairing_refused` |

A refused request does not use the secret up; the limits in [`api.md`](api.md) slow down whoever sends them. The
first request that passes uses it up, and the route is closed again.

## 6. Pairing answer

On success Bridge answers `200` with a signed document ([`conventions.md`](conventions.md), section 5), signed
with the bridge key, whose inner document is:

| Member | Value |
|---|---|
| `bank_key` | the bank-data key, Ed25519, base64url of 32 bytes |
| `connector_id` | the installation id |
| `enrollment_ciphertext` | section 7, base64url of 96 bytes |
| `enrollment_encapsulated_key` | section 7, base64url of 65 bytes |
| `kind` | `pair_answer` |
| `recipient_id` | a new UUID for this pairing |
| `request_sha256` | SHA-256 of the exact request body, base64url |
| `storage_key_epoch` | the epoch the gate publishes when the answer is sent (section 9) |
| `token` | the device token, 32 random bytes in base64url. Bridge stores only its SHA-256 |
| `unlock_slot_id` | a new UUID for the phone's device slot |
| `v` | `1` |

The phone checks, in order:

1. the signed document, with the bridge key from the QR: `signed.malformed`, `signed.bad_signature` or
   `signed.wrong_kind`;
2. exactly the members above: `answer.malformed`;
3. `request_sha256` is the SHA-256 of the body it sent: `answer.request_mismatch`;
4. `bank_key` and `token` decode to 32 bytes, the encapsulated key to 65 and the ciphertext to 96, the three ids
   are valid UUIDs and the epoch an integer: `answer.malformed`;
5. the enrollment opens and its plaintext is exactly as in section 7: `answer.enrollment_invalid`.

A false Bridge, or a real one restored to a new host without its `/identity` volume, fails at step 1. The phone
can't tell the two apart and says so in one message: Bridge's identity changed; pair again only if you moved or
restored it.

## 7. Enrollment

The device unlock credential is sealed to the phone's recipient key exactly as in `ln-pair` version 2,
section 7. HPKE `info` is `ln-pair-unlock-enrollment-v1`. The AAD is 119 bytes:

```text
ASCII("LNPAIR-UNLOCK-ENROLLMENT-AAD-v1")     31 bytes
|| raw connector_id                          16
|| raw recipient_id                          16
|| raw unlock_slot_id                        16
|| SHA-256(phone recipient public key)       32
|| uint64_be(storage_key_epoch)               8
```

The plaintext is exactly these 80 bytes, the credential being 32 random bytes:

```json
{"v":1,"device_unlock_credential":"<43 characters of base64url>"}
```

An all-zero credential is refused. The ciphertext is 96 bytes.

## 8. What the phone keeps

| Value | Where |
|---|---|
| origin, bridge key, bank-data key, connector id, recipient id, unlock slot id | app database |
| device token | Keychain |
| device unlock credential | Keychain, behind Face ID (`biometryCurrentSet`), never backed up |
| highest storage-key epoch seen | the answer's epoch; only ever raised ([`unlock.md`](unlock.md)) |
| outbox state | empty: no manifest seen ([`outbox.md`](outbox.md)) |

The phone replaces everything it held for an earlier pairing with this Bridge, including its outbox state.

## 9. Replacing a phone, and a new root every time

Bridge has at most one paired phone. While one is paired, `pair` asks whether to replace it, and the old phone
keeps working until the new one has passed section 5.

Every pairing ends with a new root key ([`storage.md`](storage.md), section 3): the first phone, a replacement,
and a pairing after a restore alike. So `pair` never has to know whether the vault was restored, which it can't
always tell: on the same host a restored copy looks like any other vault. After a new phone has passed section 5,
Bridge, in this order:

1. writes a revoke marker for every pairing that the database or the gate lists. When the markers' directory is
   missing, as on a new host after a restore, it makes the directory with those markers already in it
   ([`storage.md`](storage.md), section 4);
2. in one transaction, stores the new pairing and its slot, removes the old slots, and records that a rotation
   is owed; then publishes the gate, with `rotation_owed`;
3. deletes the old phones' outboxes;
4. makes the new root;
5. answers.

A crash before step 2 leaves no new pairing: the phone gets no answer and the owner runs `pair` again. A crash
after step 2 leaves the rotation owed, and the next open finishes it.

The answer carries the epoch that the gate publishes when the answer is sent: the new root's, or the earlier one
when the rotation could not finish and is owed. The phone refuses only an epoch below the highest it has seen, so
it follows either. An epoch that was never published would make it refuse every later challenge.

## 10. Vectors

[`vectors/pairing-v1.json`](vectors/pairing-v1.json) holds the fixed keys and secrets, the QR text, three pasted
forms that must parse, 21 QR texts that must not (with their errors), the canonical framings, the MAC input and
MAC, the request body and its digest, eight requests Bridge must refuse, the enrollment AAD, plaintext,
randomness and ciphertext, and the signed answer with nine forms the phone must refuse.
