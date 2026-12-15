# Threat boundary

> **Status: version 1, draft for review.** This is the statement that the code, the guides and the app must not contradict. Product
> words may be shorter; they may not claim more.

## 1. What Bridge is for

Bridge fetches your transactions from your bank and hands them to your one paired iPhone, as files only that phone
can open. Only the phone starts a fetch, and only after Face ID. The vault is closed except during a sync, an admin
session or a terminal command; with one sync a day it is closed about 99.9% of the time.

## 2. Keys and where they live

| Secret | Lives in | Can |
|---|---|---|
| Root key | vault process memory only; wrapped for each slot | open the database |
| Passphrase | you; typed on the admin page or in a terminal, read only by the vault process | open the vault |
| Device unlock credential | the phone's Keychain, behind Face ID | open the vault for one sync |
| Recovery code | printed, optional; used only in a terminal | open the vault |
| Phone recipient key | the phone's Secure Enclave | open `.lnx` files |
| Phone signing key | the phone's Secure Enclave; its public half in the gate | sign syncs, acknowledgements, rejects |
| Device token | the phone's Keychain; Bridge keeps its SHA-256 | read ciphertext and challenges, nothing else |
| Bridge key | a plain file in `/identity`, in no backup | prove who Bridge is; decrypts nothing |
| Bank-data key | the vault | sign `.lnx` files and manifests |
| Enable Banking key | made in the vault; only its public half leaves | sign bank requests |
| GoCardless secret ID and key | typed once in a terminal; kept in the vault | read your bank data at GoCardless |
| Challenge key | vault process memory, 90 seconds | open one sealed sync request |
| Pairing secret | vault process memory, 10 minutes, one use | let one phone pair |

## 3. What Bridge protects

- **A copied disk, snapshot or backup** reveals no transaction, account, balance, bank identity, provider secret
  or private key to someone without one of the three unlock secrets. The passphrase guards it, so it is only as
  strong as the passphrase: the generated one has 120 bits, and Argon2id at 256 MiB makes each guess costly.
- **A backup** never holds the bridge key or the revoke markers, so it can't be used to answer your phone, and a
  backup put back can't let a removed phone in.
- **The network and the ingress** never see a transaction or what a `.lnx` file holds. Files are encrypted to your
  phone's key and signed with the bank-data key.
- **A false Bridge** can't get your phone's credential: the phone checks the challenge's signature with the pinned
  bridge key before Face ID.
- **A stolen device token** reads ciphertext only. It can't start a fetch, acknowledge, reject or end your
  challenge, because those need the phone's signature. It can use up its own request count, which slows your phone
  until you pair again.
- **A removed phone, an old passphrase or an old recovery code** can't open data fetched after the removal, even
  with an old copy of the gate, because removal makes a new root.
- **A torn copy** taken while the vault was open is refused rather than opened.
- **Pairing** happens only in a terminal on the host, so no web page, ingress or relay sees the pairing secret.
- **Erasure.** Keys and transactions leave memory when the vault process exits. It exits once its syncs, sessions
  and commands have ended; a challenge never keeps it alive, and it never goes back to waiting.

## 4. What Bridge does not protect

- **A host broken into during a sync or an admin session.** Everything in the vault is exposed.
- **A host broken into while idle.** Nothing is exposed at once. With the bridge key, an intruder can answer your
  phone's next sync and collect its credential; with a copy of the disk that credential opens the copy. With root on
  the host, a passphrase typed in a terminal since Docker started may still be in memory.
- **A copy of the disk that includes `/identity`**, followed by anyone who once answers your phone (through your DNS,
  your Cloudflare account or your tailnet). Do not copy `/identity`.
- **Your passphrase, phished or watched.** It opens the admin page from wherever your profile serves it: revoke your
  phone, disconnect a bank. With a copy of the disk it opens the copy. It never shows a transaction and can't pair a
  phone without a terminal on the host.
- **Old backups.** They still open with the secrets that were current when they were taken. After a change of
  passphrase or recovery code, make a new backup and delete the old ones.
- **A revoke on a full disk.** The marker is a new file, so it can fail. `revoke-phone` then says so loudly and the
  phone stays in until there is room or the container is stopped.
- **A download already under way when you revoke the phone.** Bridge looks for the marker between the pieces of a
  download, but a file already handed to the ingress may still arrive.
- **The rule that only the phone starts a fetch** is a rule in the program, not in the keys. Whoever has the
  passphrase, or the phone's credential, can open the vault.

## 5. What each ingress sees

| | `caddy` | `cloudflare` | `tailscale` |
|---|---|---|---|
| TLS ends at | your Caddy container | Cloudflare | your Tailscale container |
| The third party sees in plain text | nothing | the device token, bank callbacks, the admin pages, the passphrase typed there, live sessions | nothing |
| The ingress container, if broken into, sees | the token, the admin pages, the passphrase at each sign-in through it | the same, in `cloudflared` | the same |
| Strangers reach | the phone API and, unless only an SSH tunnel serves it, the sign-in page | the phone API; Cloudflare Access stops them before the sign-in page | only your tailnet |

In every profile the ingress sees ciphertext only for bank data. With the `cloudflare` profile, Cloudflare could use
an admin session while it lasts, and with your passphrase and a copy of your disk could open the copy.

## 6. What stays visible

To anyone who can watch the ingress or read `/data` while the vault is closed: that Bridge exists and when the phone
talks to it; the sizes and times of batches, manifests and job records; the job states and failure classes; the
installation id, the pairing's ids, the token's digest and the phone's public keys; the storage epoch and whether a
rotation is owed; and the revoke markers. None of this names a bank, an account or a transaction.

## 7. What the owner must do

- Keep `/identity` out of every backup and copy.
- Keep the generated passphrase in a password manager, and print the recovery code if you want one.
- After a break-in, or a lost copy that may include the bridge key: stop Bridge; start the signed image on a clean
  host with your data and without `/identity`; disconnect every bank (or revoke the consents at the bank), delete the
  Enable Banking key in its control panel and the GoCardless secret at GoCardless; then `lnbridge reset`, set up and
  pair again. What was on the copy stays readable to whoever opened it.
- On a full disk, make room or stop the container if a revoke fails.
