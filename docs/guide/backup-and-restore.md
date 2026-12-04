# Backup and restore

A backup holds the vault: encrypted, so it opens only with the passphrase, the recovery code or your phone. It
never holds `/identity`, the volume with Bridge's own key and the revoke markers.

**Never back up or copy the `identity` volume** (`ledgernode-bridge_identity`). With it, a copy could answer your
phone as Bridge. If your host's backup tool copies Docker volumes, exclude that one.

## Make a backup

```bash
docker exec bridge lnbridge backup > bridge-backup.tar
```

Without `-it`. It waits until the vault is closed, so it may pause while a sync runs, and says if a rotation is owed.
Keep the file where your other backups go.

Old backups still open with the passphrase and recovery code that were current when they were made. After you change
either, make a new backup and delete the old ones.

Copying the `data` volume while the container is stopped works too.

## Restore

On a new host, install as usual (with the same profile and names) and run `docker compose up -d`, but don't run
`setup`. On the same host, keep everything as it is. Then, in `deploy/`:

```bash
docker compose stop bridge
docker run --rm -i -v ledgernode-bridge_data:/data \
  alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc \
  sh -c 'rm -rf /data/vault && tar -xf - -C /data && chown -R 65532:65532 /data/vault' < bridge-backup.tar
docker compose start bridge
docker exec -it bridge lnbridge pair
```

The image is Alpine 3.25, pinned by digest; any small image with `tar` does instead. `pair` asks for the passphrase of the backup and pairs your
phone again; it always does, because a restored vault starts its files over. The banks stay connected, as the backup
knew them.

- **On a new host** no phone is served until you pair.
- **On the same host** an older backup shows: the phone notices it is older and asks you to pair.
- A phone you had revoked stays out, because its marker lives in `/identity`, which the restore doesn't touch.

## A torn copy

A copy taken while the vault was open, by a tool that copies volumes under a running container, is refused rather
than opened: the phone's sync fails. If you know the copy is the one you want:

```bash
docker exec -it bridge lnbridge accept-copy
```

It asks you to confirm and for the passphrase, then opens the copy as it is.
