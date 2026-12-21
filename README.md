# LedgerNode Bridge

**Bring your bank transactions to the LedgerNode iPhone app through a server you run yourself.**

Bridge fetches your transactions when your iPhone asks and hands them over as encrypted files that only
your paired iPhone can open.

[Install](docs/guide/README.md) · [Protocol](spec/README.md) · [Architecture](ARCHITECTURE.md) ·
[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/guide/images/banks-dark.webp">
  <img src="docs/guide/images/banks-light.webp" alt="Banks page with two connected banks, their accounts and when each consent ends">
</picture>
</p>

<table>
<tr>
<td width="50%" valign="top">

**One paired iPhone**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/guide/images/phone-dark.webp">
  <img src="docs/guide/images/phone-light.webp" alt="Phone page showing the paired iPhone">
</picture>

</td>
<td width="50%" valign="top">

**Encrypted files, ready to collect**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/guide/images/outbox-dark.webp">
  <img src="docs/guide/images/outbox-light.webp" alt="Outbox page with one delivery waiting for the phone">
</picture>

</td>
</tr>
</table>

<sub>The banks, accounts and IDs in the screenshots are invented.</sub>

## What it does

- **You run it.** One container on your own server or NAS, with your own Enable Banking application, or
  GoCardless Bank Account Data secrets you already have.
- **Your iPhone starts every fetch.** Each sync needs Face ID. There is no background schedule.
- **Data is encrypted at rest.** Storage opens for a sync or an administration task, then closes.
- **Files are for one phone.** Each file is encrypted for your paired iPhone and signed by your Bridge.
- **You choose how the phone reaches it:** Tailscale, Cloudflare Tunnel or Caddy.

## Get started

Follow the [install guides](docs/guide/README.md). They use the signed image pinned in
[deploy/compose.release.yaml](deploy/compose.release.yaml); you can also build from source.

## About the project

Bridge must always be software that users run themselves. LedgerNode does not operate, and will not
accept contributions that create, a hosted Bridge or relay. LedgerNode does not receive your banking
credentials, bank data or decrypted files. Bridge is independent software; Enable Banking, GoCardless,
Tailscale, Cloudflare and Caddy do not endorse or support it.

Report security problems privately, as described in [SECURITY.md](SECURITY.md). Never post bank data,
keys or tokens in an issue.

Released under the [MIT License](LICENSE). Developed with extensive AI assistance under the author's
direction and review.
