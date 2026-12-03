# Upgrade and roll back

Bridge is built from this repository on your host. An upgrade builds the new version and starts it in place.

## Before an upgrade

Make a [backup](backup-and-restore.md). Read the release notes: an upgrade may change the database.

## Upgrade

In the repository:

```bash
git pull
cd deploy
docker compose up -d --build
../scripts/check-host.sh
```

The new version starts at once. If it changes the database, the change happens at the next open of the vault (the
next sync or sign-in), into a new copy; the old copy is kept so you can roll back. The first time Bridge hands your
phone new files after the upgrade, it stops keeping the old copy.

`lnbridge status` says "keeping previous generation" while the old copy is kept.

## Roll back

Only while the old copy is kept, that is, before the phone's first sync after the upgrade has delivered files.

```bash
git checkout <the version you had before>
cd deploy
docker compose up -d --build
docker exec -it bridge lnbridge rollback
docker exec -it bridge lnbridge pair
```

`rollback` asks you to confirm, then points Bridge back to the kept copy. Pair the phone again afterwards.

An older version refuses a database a newer one has changed. If the old copy is no longer kept, restore the backup
you made before the upgrade instead, with the older version running.

## The ingress images

The images of Caddy, `cloudflared` and Tailscale are pinned in `deploy/compose.yaml` and change only with Bridge's
own releases. Don't change them by hand: a newer ingress can log what the pinned one doesn't.
