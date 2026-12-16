# A second installation on one host

One Bridge serves one phone. For another person's banks and phone, run a second installation beside the first.
It has its own vault, passphrase, volumes and ingress, and shares nothing with the first.

## Name it

Give the second installation a name in its own settings file, such as `LNB_NAME=bridge-two`: lowercase letters,
digits and inner hyphens. Leave the first installation without one, so it keeps the name `bridge`.

The name is used for:

- the containers: `bridge-two`, and `bridge-two-tailscale` or `bridge-two-cloudflared`;
- the Tailscale node, so the phone name is `bridge-two.<your tailnet>.ts.net`;
- the project, so the volumes are `ledgernode-bridge-two_data` and so on.

Choose the name before the first start, and never change it afterwards. A new name gets new, empty volumes, and the
old vault stays behind in volumes that no container uses.

## Choose its profile

Use `tailscale` or `cloudflare`. Two `caddy` installations can't both use the host's ports 80 and 443.

- **Tailscale**: set `LNB_PHONE_HOST=bridge-two.example.ts.net` and `LNB_ADMIN_HOST=bridge-two.example.ts.net:8443`,
  with your tailnet's name, and use a new auth key.
- **Cloudflare**: use a tunnel of its own, with two names of its own and Cloudflare Access on its admin name.

## Start it

- **From the repository**: keep the second installation's settings in a file of their own, such as
  `deploy/.env.bridge-two`, then run `docker compose --env-file .env.bridge-two up -d` in `deploy/`. To check
  them, run `scripts/check-host.sh --env deploy/.env.bridge-two`.
- **With a compose manager on Unraid**: add a second stack with the same compose file and the second settings file.
  The manager names the project after the stack, so the stack's name prefixes the volumes, and `LNB_NAME` still
  names the containers and the Tailscale node.

Then follow [First run](first-run.md) with the second installation's name in every command, such as
`docker exec -it bridge-two lnbridge setup`. The guides write `bridge`, but Bridge's own hints use the name you
set.
