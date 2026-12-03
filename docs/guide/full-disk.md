# A full disk, and a revoke that fails

## Syncs

Before it contacts a bank, Bridge asks the file system for room for twice its database plus one full batch. If there
isn't room, the sync ends with "disk full" in the app, before any bank is asked. Before a key rotation it asks for
twice the database plus 8 MiB. Make room on the disk that holds Docker's volumes, then sync again.

A write that fails for want of room is reported as a full disk, whatever the database says.

## A revoke that fails

Revoking a phone writes a small new file, a marker. On a full disk that write can fail:

```bash
docker exec bridge lnbridge revoke-phone
```

then says so, loudly, and **the phone is not shut out**: it can still sync. Do one of these at once:

- make room, then run `revoke-phone` again; or
- stop Bridge, so nothing is served, until there is room:

  ```bash
  docker compose stop
  ```

  in `deploy/`. Start it again once you have made room, then run `revoke-phone` before anything else.

The Phone page's revoke writes the same marker and fails the same way.

## Finding room

Docker's own leftovers are a common cause: old images and build cache. `docker system df` shows them, and
`docker image prune` and `docker builder prune` remove what no container uses. Never delete Bridge's volumes to make
room: `ledgernode-bridge_data` holds the vault, and `ledgernode-bridge_identity` holds Bridge's key and the markers.
