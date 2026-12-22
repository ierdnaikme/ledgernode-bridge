# Banks

The **Banks** page lists every connected bank: its provider, the date its consent ends, the last fetch, and the
accounts it shares. The page never shows a transaction and never starts a fetch; only your phone does.

## Connect

"Connect a bank", then the country and the bank. Log in at the bank **in the browser**, not in its app (see
[when a bank's app doesn't bring you back](bank-app-does-not-return.md)). The bank sends you back to a Bridge page on
the phone's name; return to the admin page to see the bank. A bank's page may stay open up to 10 minutes with
Enable Banking and 20 with GoCardless; your session doesn't close in the meantime.

## Consents end

Every bank gives Bridge a consent for a limited time, shown on the page. It is often 90 days, but some banks grant
far less, even one day. A bank whose consent ends soon is marked. "Renew" asks for a new consent and keeps the
accounts, so the rows already on your phone are recognised.

## When a bank fails

"Last fetch failed" marks a bank whose last fetch didn't work, and the card says why. If it says there is nothing to
renew, wait and sync again later: the fault is often the bank's own, and its app may be down too. The next fetch
catches up on what was missed. A failed fetch counts towards the [four a day](every-sync.md).

One bank that fails doesn't hold back the others. Their new transactions still go to your phone.

## Disconnect

"Disconnect" asks the provider to revoke the bank's consent, then stops fetching from it. The transactions already
on your phone stay there. If the provider doesn't confirm, the bank stays connected and the page says so. "Remove it
from Bridge anyway" exists for a bank that can't be revoked this way; then revoke the consent at the bank itself.

**Disconnect every bank before you delete an installation.** A consent left live has nothing left to revoke it.

## GoCardless

GoCardless takes no new customers, so this is only for people who already have its secret ID and key. They are
typed in a terminal, never on a page:

```bash
docker exec -it bridge lnbridge gocardless
```

It asks for the passphrase, the secret ID and the secret key (the key without echo), checks them with GoCardless,
then stores them in the vault. The **GoCardless** page then checks or deletes them, and banks can be connected
through GoCardless on the Banks page. GoCardless's redirect is `https://<your phone name>/gc/callback/…`.

## While a sync runs

A page that needs the vault waits a few seconds for a running sync. If the sync takes longer, the page says a sync
or a terminal command has the vault open; try again in a minute.
