# Install with Cloudflare

A Cloudflare Tunnel connects out from your host, so no port is opened. TLS ends at Cloudflare: it sees the
phone's device token, the bank callbacks, the admin pages and the passphrase you type there, in plain text, though
never a transaction. Cloudflare Access must guard the admin page.

## Before you start

- A host with Docker Engine 23 or newer and the Docker Compose plugin 2.20 or newer.
- A domain on Cloudflare, and two names one level below it, such as `bridge.example.com` for the phone and
  `bridge-admin.example.com` for the admin page. Cloudflare's free certificate covers one level only, so
  `admin.bridge.example.com` doesn't work.

## In Cloudflare's dashboard

1. **Make a tunnel**: Networking, Tunnels, "Create a tunnel". Copy its token from the command it shows; don't run
   the command.
2. **Guard the admin name**: Zero Trust, Access, Applications, a self-hosted application for
   `bridge-admin.example.com` only, with a policy that lets in your own login. **Never put Access in front of the
   phone's name**: the phone can't sign in to it, and banks send you back to that name.
3. **Add two routes** to the tunnel, as published applications:
   `bridge.example.com` to `http://bridge:8787`, and `bridge-admin.example.com` to `http://bridge:8788`.

## Install

```bash
git clone https://github.com/ierdnaikme/ledgernode-bridge.git
cd ledgernode-bridge/deploy
cp .env.example .env
```

Edit `.env`, typing the token into the file yourself:

```
COMPOSE_PROFILES=cloudflare
LNB_PROFILE=cloudflare
LNB_PHONE_HOST=bridge.example.com
LNB_ADMIN_HOST=bridge-admin.example.com
TUNNEL_TOKEN=<the tunnel's token>
LNB_ACCESS_CONFIRMED=1
```

Set `LNB_ACCESS_CONFIRMED=1` only once Access guards the admin name. Bridge can't see Access, so until then
`lnbridge status` and the status page warn that the sign-in page may be on the internet.

```bash
../scripts/check-host.sh
docker compose up -d
../scripts/check-host.sh
```

The dashboard shows the tunnel as healthy. Open `https://bridge-admin.example.com/ui/`: Access asks you to log in,
then Bridge says it isn't set up yet. Go on with the [first run](first-run.md).

## Logs

`cloudflared` runs at log level `fatal`, because at its default level it logs the whole address of a failed
request, and a bank callback's address holds its code. So its log won't say when the tunnel is down. Bridge's
status does: if the phone API has had no request for three days, `lnbridge status` and the status page say the
ingress may be down.

## On Unraid

Either of two ways:

- **A compose manager** (Compose Manager or Compose Manager Plus, from the Apps tab): add a stack, paste
  `deploy/compose.release.yaml` as its compose file and your settings as its `.env`, without a `COMPOSE_FILE` line,
  then Compose Up. The file needs nothing beside it. The stack's folder is on the flash drive by default, which is
  fine: it holds only those two files, and the vault lives in Docker's volumes. The manager doesn't check for
  updates of an image pinned by digest: to upgrade, replace the `image:` line and Compose Up again.
- **The repository**: install the Docker Compose plugin, clone the repository onto the array or a pool, and run the
  commands above from Unraid's terminal or over SSH.

Docker warns on Unraid that the kernel doesn't support swap limits. That is harmless only while the server has no
swap: `cat /proc/swaps` must show nothing below its header. `scripts/check-host.sh` checks this, and needs the
repository.

Run Bridge's commands from Unraid's terminal or over SSH. They don't work in the container's console, which needs
a shell the image doesn't have. Don't use a web terminal reached through Cloudflare for `setup`, `pair`,
`gocardless` or `recovery-code`: it is a web page, and those secrets must not pass through one.

## An SSH tunnel

As with Caddy, `COMPOSE_FILE=compose.yaml:compose.loopback.yaml` in `.env` adds `127.0.0.1:8788` on the host for an
SSH tunnel. See [Install with Caddy](install-caddy.md#an-ssh-tunnel).
