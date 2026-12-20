# LedgerNode Bridge

A self-hosted container that fetches your bank transactions and hands them to the LedgerNode iPhone
app as encrypted files that only your paired iPhone can open.

Install from the signed container image pinned in
[deploy/compose.release.yaml](deploy/compose.release.yaml) (or build from source) using the guides
in [docs/guide](docs/guide/README.md). The protocol is frozen at [version 1](spec/README.md).

## What it does

- **You run it.** Bridge is one container on your own server or NAS, with your own Enable Banking
  application, or GoCardless Bank Account Data secrets you already have.
- **Your iPhone starts every fetch.** Each sync needs Face ID. There is no background schedule.
- **Data is encrypted at rest.** Storage opens for a sync or an administration task, then closes.
- **Files are for one phone.** Each file is encrypted for your paired iPhone and signed by your
  Bridge.
- **You choose how the phone reaches it:** Tailscale, Cloudflare Tunnel or Caddy.

Bridge must always be software that users run themselves. LedgerNode does not operate, and will not
accept contributions that create, a hosted Bridge or relay. LedgerNode does not receive your banking
credentials, bank data or decrypted files.

LedgerNode Bridge is independent software. Enable Banking, GoCardless, Tailscale, Cloudflare and
Caddy do not endorse or support it.

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before you open a pull request. Report security problems
privately, as described in [SECURITY.md](SECURITY.md). Never post bank data, keys or tokens in an
issue.

## License and development disclosure

LedgerNode Bridge is released under the [MIT License](LICENSE).

This project is developed with extensive AI assistance under the author's direction and review.
