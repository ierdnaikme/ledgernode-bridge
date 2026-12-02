# Gate, generations and root rotation

> **Status: version 1, draft for review.** This document binds Bridge alone: the phone never reads these files, so it has no
> test vectors. Each file below carries a format version, and a new Bridge reads the one before it.

## 1. Volumes and files

| Path | Holds | In a backup |
|---|---|---|
| `/data/vault/pointer` | which generation is current, and which one is kept for a rollback | yes, last |
| `/data/vault/open` | the open mark's copy on the data volume (section 6) | no |
| `/data/vault/<generation>/state.db` | the SQLCipher database, and its journal after a crash | yes |
| `/data/vault/<generation>/gate` | front's index (section 2) | yes |
| `/data/vault/<generation>/checksums` | the digests written when the vault closed, or by `backup` (sections 6 and 7) | yes |
| `/data/outbox/<recipient_id>/` | batches, the signed manifest, stored acknowledgements and rejects | no |
| `/data/jobs/` | job records ([`unlock.md`](unlock.md), section 9) | no |
| `/identity/bridge.key` | the bridge key | no |
| `/identity/revoked-<connector_id>/` | revoke markers (section 4) | no |
| `/identity/open-<connector_id>` | the open mark (section 6) | no |

`/identity` is its own small volume. It is in no backup, and the guide says not to copy it, so a stolen backup
holds neither the bridge key nor the markers. If it is lost, Bridge makes a new bridge key and the phone pairs
again.

A generation is a directory named `gen-` and 32 lowercase hex characters. The pointer is canonical JSON:

```json
{"current":"gen-…","format":1,"keep":null}
```

`keep` names the generation kept for `lnbridge rollback` after an upgrade, or is `null`. It is in the first
release, because an image that doesn't know a member refuses the pointer.

Every file that front or a later open relies on is written the same way: write, fsync, rename, fsync of the
directory. SQLite runs with `synchronous = EXTRA`, `temp_store = MEMORY` and `secure_delete = ON` on the main
database and on every attached one, set and read back at each open.

## 2. The gate

The gate is front's only index while the vault is closed. Only the vault process writes it, and the database wins
over it whenever the two differ. It holds:

| Value | Used by |
|---|---|
| format, `gate_version` 2, `connector_id`, `storage_key_epoch` | every reader |
| each slot: kind, slot id, recipient id (device only), public key, root wrapper; for the passphrase slot also the Argon2id salt and parameters | the vault process, to open |
| the pairing: recipient id, SHA-256 of the device token, the signing public key, the recipient key id | front, to check tokens and signatures |
| `rotation_owed` | `status`, the admin page, every open |
| `builds_paused`, `rows_left_out`: whether builds wait for a new version, and whether rows are left out ([`outbox.md`](outbox.md), sections 2 and 7) | `status`, the admin page |

Front checks on each request whether the gate changed. It reads the pointer, then the gate, and reads both again
when the gate it named is gone, because a flip can fall between the two reads.

When the database is open, the vault process compares it with the gate and repairs the gate from it. A slot the
gate lists but the database doesn't store is dropped. The Argon2id parameters in the gate must equal the
database's.

## 3. A new root

Removing or replacing any slot makes a new random root and raises the storage epoch: a removed phone, a replaced
phone, a changed passphrase and a new or removed recovery code. So does every pairing
([`pairing.md`](pairing.md), section 9). A new epoch alone is not enough: the removed secret and an old copy of the
gate would still give the root.

1. Stop a running sync first, and drop every unlock challenge the vault process holds: a challenge names the
   epoch that is about to end ([`unlock.md`](unlock.md), section 8). The command or page answers when the change
   is done.
2. Make a new generation directory. Export the database into it under the new key.
3. Wrap the new root for every slot that stays, and for a changed passphrase or recovery code the new slot.
   Slots are key pairs ([`unlock.md`](unlock.md)), so no secret is needed except a new one.
4. Write the gate and the checksum file, open the new database and check it.
5. Flip the pointer to the new generation, with `keep` set to `null`.
6. Delete the old generation, and the new generation's checksum file: the vault stays open and writes there now.

Until step 5 the old generation is current and its secrets work; after it, only the new one's. A changed
passphrase or recovery code exists only in the new generation, so a new code is shown before the flip.

If the rotation can't finish (room, time, a crash), it is *owed*. Three things say so without a key, none alone:
`rotation_owed` in the gate, a marker for a pairing the gate still lists, and an older generation that still has its
database. `lnbridge status` and the admin page show it. While one is owed, Bridge fetches nothing; every open tries
again, and so does `lnbridge rotate`.

After a failed rotation the pointer decides, not the error: if the pointer moved, the process stops and opens anew.

Room: before it rotates, Bridge asks the file system for twice the database plus 8 MiB. Room is never read from
SQLite's error text.

## 4. Revoke markers

A marker is an empty file `/identity/revoked-<connector_id>/<recipient_id>`. The installation id in the directory's
name means that `/identity` copied from another installation carries no marker that counts here, and none that
hides this one's.

- **Revoking** writes the marker first, then removes the token and the slot in the database and the gate, deletes
  the pairing's outbox directory, and makes the new root last. The files go before the rotation because they may be
  what fills the disk, and after the commit so a crash never deletes the files of a phone that is still in.
- `lnbridge revoke-phone` writes only the marker. It needs no key and takes no lock; it works with front stopped,
  and reads the pointer and the gate again if a flip falls between. The rest follows at the next open.
- **Front** refuses a pairing as soon as its marker exists, and looks again between chunks of a download.
- **The vault process** refuses a pairing by its marker alone, looks before each bank contact, each commit of
  fetched rows, each file and once at the end, and then rotates in the same run.
- **Replacing a phone** writes the old pairing's marker once the new phone has passed the pairing check. Between that
  marker and the commit neither phone is in; `pair` again is the way out.
- A marker is never removed by a repair. Markers go into the database before the gate is written.
- The directory is looked for first and the marker second. A directory that is missing or can't be read stops every
  pairing. A file in it that is no marker stops nobody.
- Only `setup` and `pair` make the directory, with one rename and the markers already in it; never a plain start or a
  restore. So a copy restored on a new host, without its `/identity`, serves no phone until it is paired again. On
  the same host the directory stays (section 7).
- A marker is a new file, so a full disk can refuse it. `revoke-phone` then fails loudly and the phone stays in; the
  guide says to make room or stop the container.

## 5. Every open, every start

Every vault process that opens the vault runs, in this order, before anything that writes bank data:

1. remove what a crash left: an old generation, a half-made one, `.publish-*` files (needs no key, spares `keep`);
2. check the checksum file or the open mark (section 6);
3. unlock; open the database;
4. apply the markers to the database; delete a revoked pairing's outbox. Markers go into the database before the
   gate is written (section 4);
5. repair the gate (section 2);
6. compare the manifest on disk with the database. A manifest newer than the database means an older copy of the
   vault was put back beside the outbox: apply nothing from the outbox, fetch nothing, and ask to pair
   (`restored_copy`). This comes before step 7, which writes the manifest again;
7. apply the stored acknowledgements and rejects ([`outbox.md`](outbox.md), section 8);
8. repair the outbox: delete a half-built delivery, write a missing manifest, void a delivery whose waiting files are
   missing or damaged;
9. rotate, if one is owed.

A write that fails for want of room stops the fetch, never the open.

When the container starts, before front serves anything, it syncs the pointer's directory and then deletes any
generation that is neither current nor kept. After a kill behind a flip, the old generation would otherwise stay
on disk until the next open, and the removed secret opens it. If this step fails, front starts anyway and `status`
says a rotation is owed.

## 6. Torn copies

A copy of `/data` taken while the vault is open can be torn: database and gate from different moments.

- **On open** the vault process looks at the open mark. If the same mark is in both places, a crash left it, and
  the process keeps it. Otherwise it writes a new random mark to `/identity/open-<connector_id>` first and to
  `/data/vault/open` second. Only then does it remove the current generation's checksum file. The mark sits beside
  the pointer, not in a generation, so it stays good when an open rotates.
- **On close** it writes the checksum file into the current generation: SHA-256 of the database, of its journal if
  there is one, and of the gate. Then it removes `/data/vault/open`, then `/identity/open-<connector_id>`.
- **On the next open** it requires either a checksum file whose digests match, or the same open mark in both
  places. Neither is refused as `vault.torn_copy`, by name.

A crash at any point of these steps leaves one of the two: a checksum file that still matches, or the same mark
in both places.

A crash together with a lost `/identity` looks the same as a torn copy. `lnbridge accept-copy` is the way out: it
names the generation, warns that a torn database may lose its last changes, asks for the passphrase and for
confirmation, opens the database, runs SQLite's integrity check, and writes a new checksum file only if that passes.

## 7. Backup, restore and upgrade

**Backup.** `lnbridge backup` waits until the vault is closed, with a limit, and holds the vault's lock while it
writes a tar archive to standard output: the current generation's database, its journal if a crash left one, the
gate, a checksum file, and last a pointer with `keep` `null`. `backup` has no key, so it can't close a vault that a
crash left open. It computes the checksum file itself, over exactly the files it put in the archive, whether or not
the generation had one. So a copy taken after a crash opens on another host too, where no open mark matches, and
the next open treats it like any crash. An archive cut short has no pointer and opens nowhere.
It holds ciphertext and the gate only: the outbox is rebuilt, and `/identity` stays out. It says when a rotation is
owed. Copying the volume with the container stopped works too.

**Restore.** Put the copy back, start Bridge and run `lnbridge pair`, which always makes a new root
([`pairing.md`](pairing.md), section 9) and starts the manifest versions again.

- On a new host, without the old `/identity`, no phone is served until then, because only `pair` makes the
  markers' directory.
- On the same host `/identity` stays, so a phone the copy lists is still served. An older copy shows: the phone
  refuses an older epoch and an older or missing manifest, and asks to pair ([`unlock.md`](unlock.md), section 6;
  [`outbox.md`](outbox.md), section 4). Bridge finds an outbox newer than the database (section 5, step 6). A copy
  that differs in none of these shows the phone the state it already knew, and it syncs as before.

A revoked phone stays out, because its marker lives in `/identity`.

**Upgrade.** Front is new at once; the database changes at the next open. Migrations run into a new generation,
and the old one stays, named in `keep`, so that `lnbridge rollback` in the previous image can point back to it; the
phone then pairs again. The first delivery made after the upgrade ends the keeping. Removing a slot keeps nothing.
An older image refuses a newer database.

## 8. Required tests

The implementation must show, with tests that can be run again:

- a kill, an I/O error and a full disk at every step of a rotation, a revoke, a pairing and a migration, with one
  complete generation always left and the next open finishing the change;
- the same for the steps added here: writing a marker, the checksum file and the open mark, and the pointer's `keep`;
- a backup taken after a crash, restored on another host, and on the same host with a copy that lists no phone;
- a power cut on a disk that may lose any directory change not yet synced, on the Linux file systems people use;
- an old credential, passphrase or recovery code, with an old gate, against current data.
