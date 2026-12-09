# Running Bridge

Bridge runs on a computer of yours, fetches your transactions from your bank when your iPhone asks, and hands
them to that one phone as files only it can open. These pages say how to install and run it. They are short on
purpose: one topic each.

Where a page and the [specification](../../spec/README.md) differ, the specification wins. What Bridge protects,
and what it doesn't, is in [the threat boundary](../../spec/threat-boundary.md); nothing here claims more.

## Install

1. [Choose a profile](choose-a-profile.md): how your phone reaches Bridge.
2. Install with [Caddy](install-caddy.md), [Cloudflare](install-cloudflare.md) or [Tailscale](install-tailscale.md).
3. [First run](first-run.md): set up the vault, sign in, make the Enable Banking key, connect a bank, pair your
   phone.

For another person's banks and phone on the same host, see [A second installation](second-installation.md).

## Day to day

- [Every sync](every-sync.md): what happens when your phone syncs, and what you never need to do.
- [Banks](banks.md): connecting, renewing and disconnecting, and GoCardless.
- [When a bank's app doesn't bring you back](bank-app-does-not-return.md).

## When something changes

- [Backup and restore](backup-and-restore.md)
- [A new or lost phone](new-or-lost-phone.md)
- [A lost passphrase](lost-passphrase.md)
- [A full disk, and a revoke that fails](full-disk.md)
- [Upgrade and roll back](upgrade-and-rollback.md)
- [After a break-in](after-a-break-in.md)

## Commands

Every command runs in a terminal on the host, as `docker exec -it bridge lnbridge <command>` (`backup` and
`status` without `-it`). A [second installation](second-installation.md) uses its own name in place of `bridge`. The image has no shell, so a container console, such as Unraid's, can't run them: use the
host's terminal or SSH.
