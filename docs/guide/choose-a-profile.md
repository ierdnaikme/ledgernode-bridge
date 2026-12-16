# Choose a profile

Your phone reaches Bridge through one *ingress*, a container in front of it. You choose it with a *profile*. Bridge
itself listens only on a private Docker network and publishes no port of its own.

| Profile | Your phone needs | The admin page is at | Ports opened on the host |
|---|---|---|---|
| `tailscale` | the Tailscale app, signed in to your tailnet | port 8443 of Bridge's tailnet name | none |
| `cloudflare` | nothing | a name of your own, behind Cloudflare Access | none |
| `caddy` | nothing | a name of your own | 80 and 443 |

## What each one means

**Tailscale** keeps Bridge off the internet: only devices on your tailnet reach it, and TLS ends in your own
Tailscale container. Your phone must have Tailscale connected to sync. This is the closest to a private network.

**Cloudflare** needs no open port and works behind any router, but TLS ends at Cloudflare. Cloudflare sees in plain
text the phone's device token, the bank callbacks, the admin pages and the passphrase you type there. It never sees a
transaction: those are encrypted to your phone. Cloudflare Access must guard the admin name, and must never stand in
front of the phone's name, which the phone can't sign in to.

**Caddy** ends TLS on your own host, with certificates from a public authority. It needs ports 80 and 443 open to the
internet and two DNS names pointing at your host. Strangers can reach the phone API and the sign-in page; Bridge
limits how often they can try.

The [threat boundary](../../spec/threat-boundary.md), section 5, lists what each ingress sees.

## Names

| Profile | Phone name (`LNB_PHONE_HOST`) | Admin name (`LNB_ADMIN_HOST`) |
|---|---|---|
| `tailscale` | `bridge.example.ts.net` | `bridge.example.ts.net:8443` |
| `cloudflare` | `bridge.example.com` | `bridge-admin.example.com` |
| `caddy` | `bridge.example.com` | `bridge-admin.example.com` |

With Cloudflare, use two names one level below your domain: its free certificate covers one level. The phone name
goes into the pairing QR, so changing it later means pairing again.

## On Unraid

Unraid's own web page uses ports 80 and 443, so choose `tailscale` or `cloudflare` there. Run Bridge's commands
from Unraid's terminal or over SSH, not from the container's console.

## An SSH tunnel to the admin page

With `caddy` or `cloudflare` you can also reach the admin page through an SSH tunnel to the host. See
[Install with Caddy](install-caddy.md#an-ssh-tunnel). It is off by default and not available with `tailscale`,
where the admin page is already private to your tailnet.
