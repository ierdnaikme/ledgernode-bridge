# Install with Caddy

Caddy runs on your host, takes ports 80 and 443, and gets certificates for two names from a public authority.

## Before you start

- A Linux host with Docker Engine 23 or newer and the Docker Compose plugin 2.20 or newer. Not Unraid, whose own
  page uses ports 80 and 443.
- Two names, such as `bridge.example.com` for the phone and `bridge-admin.example.com` for the admin page, each with
  a DNS record pointing at your host's public address.
- Ports 80 and 443 reachable from the internet, forwarded by your router if there is one. Caddy needs 80 to get its
  certificates and to send plain http to https.

## Install

```bash
git clone https://github.com/ierdnaikme/ledgernode-bridge.git
cd ledgernode-bridge/deploy
cp .env.example .env
```

Edit `.env`:

```
COMPOSE_PROFILES=caddy
LNB_PROFILE=caddy
LNB_PHONE_HOST=bridge.example.com
LNB_ADMIN_HOST=bridge-admin.example.com
```

Check the settings and the host, then start Bridge. The first start builds the image, which takes a few minutes.

```bash
../scripts/check-host.sh
docker compose up -d
../scripts/check-host.sh
```

The second check looks at the running containers. When it passes, open `https://bridge-admin.example.com/ui/`: it
says Bridge isn't set up yet. Go on with the [first run](first-run.md).

## What runs

- `bridge`, the core: no port on the host, a read-only root, no capabilities, user 65532.
- `bridge-caddy`: ports 80 and 443. It keeps no access log, and its log leaves out every request's address, so a bank
  callback's code never lands in it.

## An SSH tunnel

You can also reach the admin page through an SSH tunnel to the host. Add this line to `.env`:

```
COMPOSE_FILE=compose.yaml:compose.loopback.yaml
```

Run `docker compose up -d` again. The host now has `127.0.0.1:8788`. From another computer:

```bash
ssh -L 8788:127.0.0.1:8788 you@your-host
```

and open `http://localhost:8788/ui/`. The tunnel adds a way in; the admin name through Caddy still works.

## Your passphrase and Caddy

Caddy ends TLS on your host, so no third party sees your traffic. Anyone who breaks into the Caddy container sees
the admin pages and the passphrase at each sign-in through it, as with every ingress.
