# A new or lost phone

Bridge serves one phone. Pairing another replaces it.

## A new phone, the old one in your hand

```bash
docker exec -it bridge lnbridge pair
```

Scan the QR with LedgerNode on the new phone. Once the new phone passes the pairing check, the old one is shut out.
Bridge then makes a new root key, so the old phone can't open anything fetched afterwards. The first sync on the new
phone fetches its history again.

## A lost or stolen phone

Shut it out at once, from the **Phone** page ("Revoke this phone") or from a terminal:

```bash
docker exec bridge lnbridge revoke-phone
```

`revoke-phone` needs no passphrase and works even while the vault is busy: it writes a marker that Bridge checks
before every request and between the pieces of a download. A file already handed to the ingress may still arrive.
At the vault's next open Bridge removes the phone and makes a new root key.

Then pair your new phone as above.

What the lost phone already holds stays on it; Bridge can't reach it. Its credential no longer opens anything
fetched after the revoke.

If `revoke-phone` says it failed, the disk is full: see [A full disk](full-disk.md).

## The app asks you to pair again

It means Bridge no longer recognises the phone: it was revoked, or Bridge was [restored](backup-and-restore.md) from
a copy. Run `lnbridge pair` and scan again.
