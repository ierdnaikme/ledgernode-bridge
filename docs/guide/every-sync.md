# Every sync

Day to day there is nothing to do on the host. Your phone starts every sync; Bridge never fetches on its own.

## What happens

1. LedgerNode asks for Face ID, then sends Bridge a sealed request that opens the vault for this one sync.
2. Bridge checks the disk has room, fetches from each connected bank, and builds files that only your phone can
   open, signed by Bridge.
3. The phone downloads them, resuming where it stopped if the connection drops, and says which it imported.
4. The vault closes as soon as the sync ends. With one sync a day it is closed nearly all the time.

Bridge contacts each bank at most four times in any 24 hours, whatever the phone asks: banks limit how often
they may be asked.

## What you may see in the app

- **Pair again**: the phone was removed, or Bridge was restored from an older copy. Run `lnbridge pair`.
- **A bank needs attention**: its consent ended or the bank refused. Renew it on the [Banks](banks.md) page.
- **A bank could not be reached**: at least one bank failed, and no bank had anything new. The
  [Banks](banks.md#when-a-bank-fails) page shows which bank, and why.
- **Disk full**: Bridge stopped before contacting a bank. Make room on the host; see [A full disk](full-disk.md).

## What to look at now and then

```bash
docker exec bridge lnbridge status
```

or the status page. It shows whether a rotation is owed (run `lnbridge rotate`), whether builds are paused or rows
left out, and when a request last reached each port through the ingress. If the phone API has had no request for
three days, it says the ingress may be down: check its container.

Consents end, some after 90 days, some much sooner. The Banks page marks those ending soon.

## What a sync never does

It never shows a transaction on a page, never sends one anywhere but to your paired phone, and never starts
without the phone. The admin page can't start one either.
