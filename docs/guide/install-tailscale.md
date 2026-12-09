# Install with Tailscale

Tailscale Serve runs in its own container, joins your tailnet as a device named `bridge` (or the name in `LNB_NAME`), and answers on two ports:
443 for the phone and 8443 for the admin page. Nothing is on the internet, and TLS ends in your own container.
Your phone syncs only while the Tailscale app is connected.

## Before you start

- A host with Docker Engine 23 or newer and the Docker Compose plugin 2.20 or newer.
- In your tailnet: MagicDNS and HTTPS certificates turned on (admin console, DNS).
- The Tailscale app on your iPhone, signed in to the same tailnet.
- An auth key: admin console, Settings, Keys, "Generate auth key". One use is enough: it is needed at the first start
  only.

## Install

```bash
git clone https://github.com/ierdnaikme/ledgernode-bridge.git
cd ledgernode-bridge/deploy
cp .env.example .env
```

Edit `.env`, typing the key into the file yourself. The names are your tailnet's name for the device `bridge`:

```
COMPOSE_PROFILES=tailscale
LNB_PROFILE=tailscale
LNB_PHONE_HOST=bridge.example.ts.net
LNB_ADMIN_HOST=bridge.example.ts.net:8443
TS_AUTHKEY=<the auth key>
```

If your tailnet already has a device called `bridge`, the new one is named `bridge-1`: use that name in both lines.

```bash
../scripts/check-host.sh
docker compose up -d
../scripts/check-host.sh
```

The device appears in the admin console. Its first https answer comes about half a minute after it joins, while it
gets its certificate. Open `https://bridge.example.ts.net:8443/ui/` from a device on your tailnet: Bridge says it
isn't set up yet. Go on with the [first run](first-run.md). You can then delete the key from `.env`.

## Access rules

With the default access rules, your own devices reach each other on every port, and nothing more is needed. If you
tag the device, or your rules are stricter, allow your phone and your computer to reach it on TCP 443 and 8443.
Funnel stays off on both ports; Bridge's configuration says so explicitly.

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
a shell the image doesn't have.

## No SSH tunnel here

The SSH-tunnel port is for the other profiles. With Tailscale the admin page is already private to your tailnet,
and Bridge refuses to start with the tunnel turned on.
