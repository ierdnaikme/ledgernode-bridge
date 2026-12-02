# Deliveries and acknowledgement

> **Status: version 1, draft for review, with [`vectors/outbox-v1.json`](vectors/outbox-v1.json).**
> [`conventions.md`](conventions.md) defines the encodings, signed documents and the phone's signatures.

Bridge never hands transactions to the phone directly. It writes encrypted `.lnx` batches into an outbox, one
directory per pairing, and front serves them to that phone without opening the vault. A signed manifest says
what waits. The phone downloads, imports, commits, and then acknowledges each batch with a signature, in order.
The database decides everything; the files and the manifest are copies of it.

## 1. Deliveries

A *delivery* is batches 1 to N cut from one database state for one phone. Each batch starts where the one
before ended.

```text
building ──> open ──> settled        every batch acknowledged
                 └──> void           a reject, a revoke, 30 days, missing or damaged files
```

- At most one delivery per pairing is building or open.
- While one is open, Bridge contacts no bank. A sync that finds one open fetches nothing and ends with
  `delivery_open` ([`api.md`](api.md)). The phone imports what waits before it asks for a sync, without Face ID.
  A batch it has rejected no longer waits for it, so the phone goes on to the sync, and that sync opens the vault
  that applies the reject (sections 4 and 8).
- A delivery is void 30 days after the last acknowledgement that was applied, or after its creation if none was.
- A sync that finds no new rows makes no delivery and leaves the manifest unchanged.
- After a reject, a void delivery or a build that was killed, the next sync contacts the bank again. When the
  day's bank contacts are used up, the rows already stored are sent anyway.

## 2. Batches

Each batch is one `.lnx` file, container version 1 with payload version 1 or 2, exactly as
[`envelope.md`](envelope.md) and [`export-schema.json`](export-schema.json) define them, signed with the bank-data key
and sealed to the phone's recipient key. Bridge adds these limits of its own:

| Limit | Value |
|---|---|
| decrypted payload of one batch | 8 MiB |
| rows in one batch | 10,000 |
| batches in one delivery | 256 |
| overlap rows, only in batch 1, counted in its rows | 1,000 |
| context rows in one batch, counted in its rows | 1,000 |

The phone's own limits stay those of `.lnx`. Overlap rows, rows the phone already has and sent again on purpose,
go only in batch 1.

A row without a bank reference has no identity of its own: the phone tells such rows apart only within one file.
So a batch that carries one also carries, as *context*, every earlier row without a bank reference that has the
same *context key*, also when that row was in an earlier delivery. A new row and its context go in the same batch.

- The context key is the row's `source_account_key`, `credit_debit`, `booking_date`, `currency` and the numeric
  value of `amount`, so `10.5` and `10.50` are equal. It leaves `value_date` and every text out on purpose: the
  phone's own key for these rows ignores `value_date` and folds case, accents and spaces in the counterparty and
  the remittance lines. Any two rows that the phone takes for one another therefore share a context key. The extra
  rows this brings are rows the phone already has, which it counts as already imported.
- An `entry_reference` that is empty or only white space counts as no bank reference, as it does on the phone.
- Rows left out (section 7) are never context.
- A row whose context alone passes 1,000 rows is left out of every batch, and the admin page and `lnbridge status`
  say that rows are left out.

Bridge never gives an account the all-zero UUID as its `source_account_key` ([`conventions.md`](conventions.md),
section 2), although `export-schema.json`, inherited unchanged, allows it. A phone that finds one rejects the
batch without naming that account.

## 3. Manifest

`GET /v1/outbox` answers the manifest: a signed document of kind `manifest`, signed with the **bank-data key**.
Its inner document:

```json
{"batch_count":3,"batches":[{"export_id":"…","number":2,"sha256":"…","size":123456},{"export_id":"…","number":3,"sha256":"…","size":78901}],"connector_id":"…","delivery_id":"…","kind":"manifest","recipient_id":"…","v":1,"version":7}
```

| Member | Rule |
|---|---|
| `version` | at least 1. It counts within one pairing and rises with every change of what waits |
| `connector_id`, `recipient_id` | the pairing the manifest is for |
| `delivery_id` | the open delivery's UUID, or `null` when nothing waits |
| `batch_count` | N, the delivery's number of batches, at most 256; 0 with `null` |
| `batches` | the batches that still wait, in order. Empty with `null`, not empty otherwise |
| `number` | the batch's place in the delivery, 1 to N |
| `export_id` | the batch's UUID, also in its `.lnx` header; unique in the list |
| `sha256` | SHA-256 of the whole `.lnx` file, base64url |
| `size` | the file's bytes, at least 295 (an empty envelope) and at most `150 + 65 + 64 MiB + 64` |

The listed batches run without a gap and end at `batch_count`: if *k* are listed, they are numbers
`N − k + 1` to N. A manifest that breaks any of these rules is malformed.

The manifest is made from the database alone and carries no time of writing, so the same state always gives the
same bytes and a lost manifest comes back byte for byte. Before a pairing's first manifest is written,
`GET /v1/outbox` answers `404 not_found`.

## 4. The phone's check

The phone remembers, for the current pairing: the highest version it has seen and that version's inner bytes,
and, for the last delivery it imported from, its id, how many of its batches it has committed, and the reject it
sent for the next batch, if it sent one. After it reads the manifest it decides, in order:

| Condition | Verdict |
|---|---|
| a 404, and no manifest seen since pairing | `nothing_yet`: nothing waits |
| a 404 after a manifest was seen | `refuse_older` |
| the signed document fails, with the pinned bank-data key, or the manifest is malformed | `refuse_invalid` |
| another `connector_id` or `recipient_id` | `refuse_foreign` |
| `version` below the highest seen | `refuse_older` |
| the same version with other inner bytes | `refuse_changed` |
| the first listed batch comes after one the phone never committed | `refuse_gap` |
| otherwise | `accept` |

On `accept` the phone records the version and its bytes. Then, for the listed batches in order (what it has
committed or rejected is only possible in the delivery it imported from):

- a batch it has already committed: it sends the acknowledgement again;
- the batch it rejected: it sends the same reject again and stops. It imports nothing more from this delivery and
  goes on to ask for a sync. Front only stores the reject; the vault applies it when the sync opens it, and the
  next manifest no longer lists the delivery;
- any other: it downloads and imports it.

A `refuse_*` verdict stops the outbox for this sync: the phone shows a problem and imports nothing.
After a restore, the missing manifest and an older version are what a quiet rollback looks like, and the phone
says so.

The phone commits batch *n* before it classifies batch *n + 1* against its ledger. A context row of batch *n + 1*
may be a copy of a row in batch *n*, and only what is committed tells the two apart. Within that rule, how many
reviews a delivery of several batches needs is up to the app. The protocol also requires that each batch is
committed before its acknowledgement and that batches are committed in order.

## 5. Download

`GET /v1/outbox/{export_id}` serves one listed batch ([`api.md`](api.md) has the `Range` rules). Before it decodes
the file, the phone checks that its size and SHA-256 equal the manifest's; then it runs the `.lnx` checks with the
pinned bank-data key and its recipient key ([`envelope.md`](envelope.md)). The `.lnx` header's `export_id` must equal
the listed one.

## 6. Acknowledgement

After it has committed a batch, the phone sends `POST /v1/outbox/{export_id}/ack` with this body, at most 1 KiB:

```json
{"delivery_id":"…","export_id":"…","number":1,"protocol":"lnbridge-ack","v":1}
```

signed with `op` `ack` and an empty idempotency key ([`conventions.md`](conventions.md), section 6). It is the same
for every retry, and Bridge treats a repeat as harmless.

## 7. Reject

A batch the phone can't import must not block the ones after it for good. The phone sends
`POST /v1/outbox/{export_id}/reject`, signed with `op` `reject`, at most 32 KiB:

```json
{"app_version":"1.0.0 (100)","delivery_id":"…","export_id":"…","named_accounts":["…"],"named_rows":["…"],"number":2,"protocol":"lnbridge-reject","reason":"decode.account_name_empty","v":1}
```

| Member | Rule |
|---|---|
| `reason` | 1 to 64 of `a-z`, `0-9`, `_` and `.`: the decoder's error code |
| `named_accounts` | the `source_account_key`s from the payload that caused it; at most 64 UUIDs, sorted, no repeat |
| `named_rows` | the rows' `source_content_digest`s; at most 256 of 64 lowercase hex characters, sorted, no repeat |
| `app_version` | as in the sync body ([`unlock.md`](unlock.md), section 7) |

A reject of batch *n* voids batches *n* to N; the phone's watermark stays at the end of batch *n − 1*. Bridge then:

- leaves the named accounts and rows out of every later batch, overlap rows included, searching the whole account
  and not only the rejected batch. A name Bridge doesn't know, or one already left out, counts as unnamed;
- if nothing usable was named, builds nothing more and contacts no bank;
- ends either state when its own version or the app's `app_version` changes. Then every named row, and every row
  of a named account changed after the end of batch *n − 1*, gets a new change number, so it is sent again
  whatever the watermark says.

The admin page and `lnbridge status` say that rows are left out or that builds are paused. The gate carries both
facts ([`storage.md`](storage.md), section 2), so `status` needs no key. A sync while builds are paused ends with
`builds_paused` ([`api.md`](api.md)). The job status says nothing about rows left out: the phone knows what it
named.

## 8. What Bridge does with a statement

Front checks, in order: the token; the pairing's revoke marker; the signature with the signing key in the gate;
the body (canonical, exact members, `protocol` and `v`, the batch number 1 to 256, the path's `export_id` equal to
the body's, and for a reject the lists and reason): `400 invalid_request`. Then it compares the statement with the
current manifest and the statements it has stored but the vault has not applied yet. It reads the stored ones
first, then the manifest, and takes the first case that fits:

| Case | Answer |
|---|---|
| no manifest has been written for this pairing yet, as after a restore | `503 unavailable`; the phone sends it later |
| the export is not listed: already applied, or never this phone's | `200`, `{"result":"settled"}` |
| listed, but under another delivery or number | `400 invalid_request` |
| a statement of the same kind is already stored for this batch | `200`, `{"result":"stored"}` |
| a statement of the other kind is stored for this batch | `409 statement_conflict` |
| every listed batch before this one has a stored acknowledgement | stored on disk, then `200`, `{"result":"stored"}` |
| a listed batch before this one has no stored statement, or a stored reject | `409 out_of_order` |
| no room to store it | `507 insufficient_storage`; the phone keeps it and sends it later |

A reject voids its batch and every one after it, so nothing after a stored reject is taken. A stored file counts
only if its signature verifies, so a forged file can't hide a real statement. The next vault
open checks every stored statement again with the key in the database, applies them all in one transaction, and
then, in this order: commits, writes the manifest, deletes the stored statements, deletes the batch files.
Applying a statement twice changes nothing. Acknowledging batch *n* moves the phone's watermark to its end.

## 9. Vectors

[`vectors/outbox-v1.json`](vectors/outbox-v1.json) holds the limits, ten signed manifests with their inner documents
(one signed with the bridge key, one for another pairing), seven manifests that are signed but malformed, nineteen
phone states with the verdict and the batches to acknowledge again, to reject again and to import, an
acknowledgement and two rejects with their signed messages and signatures, ten statements Bridge must refuse, and
thirteen statements with front's answer.
