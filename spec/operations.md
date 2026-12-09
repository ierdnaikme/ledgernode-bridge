# Operations

> **Status: version 1, draft for review.** What an installation is made of, how it is configured, and the commands an owner runs.
> The guides in `docs/guide/` explain the same for people; where they differ, this document wins.

## 1. Containers

One core container, `bridge`, and one ingress container chosen with `COMPOSE_PROFILES` in `.env`. A second
installation on the same host sets `LNB_NAME` (section 2), which replaces `bridge` in the containers' names, the
Tailscale node's name and the project's name, `ledgernode-bridge`, whose name prefixes the volumes:

| Profile | Ingress | Phone needs | Admin page at | Host ports |
|---|---|---|---|---|
| `caddy` | Caddy | nothing | `LNB_ADMIN_HOST` over https; optional `127.0.0.1:8788` | 80, 443 |
| `cloudflare` | `cloudflared` | nothing | `LNB_ADMIN_HOST` behind Cloudflare Access; optional `127.0.0.1:8788` | none |
| `tailscale` | Tailscale Serve | the Tailscale app | port 8443 on the tailnet name | none |

The core listens on a private Docker network that holds only it and the ingress, on 8787 and 8788
([`api.md`](api.md)). It publishes no host port, with one exception that is off by default: in `caddy` and
`cloudflare` it may listen on 8789 as well and publish that port as `127.0.0.1:8788`, for an SSH tunnel. The ingress
never forwards to 8789, so Bridge knows a connection on it came from the host itself. Cloudflare Access must never
stand in front of the phone API: the phone can't sign in to it.

The core runs as user 65532 with a read-only root, a small `/tmp` tmpfs, no core dumps and no shell in the image. Its
memory limit and memory-plus-swap limit are equal. Images are pinned by digest and signed.

| Volume | Mount | Contents |
|---|---|---|
| data | `/data` | the vault, the outbox, job records ([`storage.md`](storage.md)) |
| identity | `/identity` | the bridge key, revoke markers, the open mark. In no backup |

## 2. Settings

| Variable | Example | Meaning |
|---|---|---|
| `COMPOSE_PROFILES` | `cloudflare` | the ingress |
| `LNB_NAME` | `bridge-two` | optional, `bridge` when unset: a DNS label naming the core's container, each ingress container after it (`bridge-two-tailscale`), the Tailscale node and the project. Bridge refuses to start on any other value and names its container in its command hints. Only for a second installation on the host: a new name starts from new volumes |
| `LNB_PROFILE` | `cloudflare` | the same, for Bridge: it decides which client-address header is read |
| `LNB_PHONE_HOST` | `bridge.example.com` | the phone API's name, without a port: the origin in the pairing QR. The phone API is always on 443 |
| `LNB_ADMIN_HOST` | `bridge-admin.example.com` | the admin page's name, with `:8443` in `tailscale` |
| `COMPOSE_FILE` | `compose.yaml:compose.loopback.yaml` | adds the SSH-tunnel port, in `caddy` and `cloudflare`: the override sets `LNB_ADMIN_LOOPBACK` and publishes 8789 |
| `LNB_ADMIN_LOOPBACK` | `0` | set by `compose.loopback.yaml`, not in `.env`: `1` makes the core listen on 8789, published as `127.0.0.1:8788` |
| `TS_AUTHKEY` | | `tailscale` only |
| `TUNNEL_TOKEN` | | `cloudflare` only |
| `LNB_ACCESS_CONFIRMED` | `1` | `cloudflare` only: `1` says Cloudflare Access stands in front of `LNB_ADMIN_HOST`. Until it is set, `status` and the status page warn. Other profiles ignore it |
| `LNB_GOCARDLESS_SANDBOX` | `0` | for testing: `1` lists GoCardless's synthetic bank, country `XX`, and lets it be connected. `check-host.sh`, `status` and the status page warn while it is on |

With `cloudflare`, use names one level below your domain, such as `bridge.example.com` and
`bridge-admin.example.com`: Cloudflare's free certificate covers one level. Every other setting, such as the admin
session's idle time, is on the admin page's settings page and lives in the vault.

## 3. Processes

**Front** starts with the container and never stops. Before it serves anything, it syncs the pointer's directory and
deletes stale generations ([`storage.md`](storage.md), section 5).

**The vault process** is `lnbridge vault`, started by front without a shell, one at a time. Its program file has mode
0111 and it makes itself undumpable, so front, which runs as the same user, can't read its memory.

| It is | Until |
|---|---|
| waiting, holding a challenge key | 90 seconds after the challenge was made |
| waiting, serving only the sign-in page | 60 seconds after its last request |
| open for a sync | the sync ends; at most 13 min 30 s |
| open for a terminal command | the command ends; at most 10 min |
| open for an admin session | 15 idle minutes (adjustable) or 60 in all; the idle clock stops while a bank link is valid: 10 minutes for Enable Banking, 20 for GoCardless |

A sync, a sign-in or a terminal command that arrives while a vault process runs joins it, so there is never a second
opener: a sync during an admin session joins it. A challenge is not work: it never keeps a process alive
([`unlock.md`](unlock.md), section 6). The process exits as soon as its syncs, sessions and commands have ended,
drops any challenge it holds, and never goes back to waiting; what arrives later starts a new process. Otherwise a
stolen token that polls for challenges would keep a process, and the secrets in its memory, alive.
Argon2id runs one at a time, for the page and the terminal alike, and a terminal command goes before a waiting
sign-in on the page.

Front hands each admin connection to the vault process without reading it, and closes every 8788 and 8789
connection it answered itself (before `setup`, the one fixed page). Front keeps the failed sign-in counts, which a vault process
would forget when it exits.

## 4. Terminal commands

Run as `docker exec -it bridge lnbridge <command>` (`backup` without `-it`), with `LNB_NAME` in place of `bridge`
when it is set. They talk to the running container through
a control socket in a tmpfs inside it, readable only by the container's user. A command that asks for the passphrase
asks every time, without echo, also while an admin session is open.

| Command | Asks for | Does |
|---|---|---|
| `setup` | | creates the vault; shows a generated passphrase once and asks you to type it back. Works only while there is no vault |
| `pair` | passphrase | shows the pairing QR and text; pairs or replaces the phone ([`pairing.md`](pairing.md)). `-r plain` or `-r color` draws the QR another way |
| `gocardless` | passphrase, the secret ID, the secret key (no echo) | checks the secrets with GoCardless, then stores them |
| `recovery-code` | passphrase | makes or replaces the recovery code; shows it before the old one stops |
| `reset-passphrase` | the passphrase or the recovery code | sets a new passphrase |
| `revoke-phone` | | writes the revoke marker; no key, no lock ([`storage.md`](storage.md), section 4) |
| `rotate` | passphrase | finishes a rotation that is owed |
| `status` | | without a key: whether a rotation is owed, whether the phone is shut out, the profile's last request |
| `backup` | | writes a backup to standard output once the vault is closed ([`storage.md`](storage.md), section 7) |
| `accept-copy` | passphrase, confirmation | accepts a vault that the torn-copy check refused ([`storage.md`](storage.md), section 6) |
| `rollback` | confirmation | points back to the generation kept before an upgrade |
| `reset` | confirmation | deletes everything |

The pairing QR is drawn inverted by default: light modules in the terminal's text colour. That reads on dark and
light themes alike; `-r plain` and `-r color` are for a terminal where it doesn't. Unraid's container console can't run
these commands, because the image has no shell: use Unraid's terminal or SSH. A web terminal reached through
Cloudflare counts as a web page, and must not be used for `setup`, `pair`, `gocardless` or `recovery-code`.

## 5. Ingress logs

No log may hold the query of `/eb/callback`, the path of `/gc/callback/…` or a request header.

| Ingress | Setting |
|---|---|
| `cloudflared` | `--loglevel fatal`: at its default level it logs the whole address of a failed request |
| Caddy | no access log; its default log without the `request` field |
| Tailscale | its default; it logs no path |

## 6. Status

`lnbridge status` and the admin page's status page show, without opening the vault: whether a vault exists, whether a
phone is paired or shut out, whether a rotation is owed, whether builds are paused or rows left out, and the time of the
last request that reached each port through the ingress. With `cloudflared` at `fatal` its own log no longer says
when the tunnel is down; a phone API that has had no request for a long time is the sign. In `cloudflare`, until
`LNB_ACCESS_CONFIRMED` is `1`, they also warn that nothing may guard the admin page: Bridge can't see whether Access is
there.

## 7. Disk space

Before it contacts a bank, Bridge asks the file system for room for twice the database plus one full batch, and
otherwise ends the job with `disk_full`. Before it rotates, it asks for twice the database plus 8 MiB. A write that
fails for want of room is reported as a full disk, whatever SQLite's error text says.
