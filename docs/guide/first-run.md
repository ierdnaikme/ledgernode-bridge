# First run

Do these once, in order, after [installing](choose-a-profile.md). You need a terminal on the host, a password
manager, the admin page in a browser, and your iPhone with LedgerNode.

## 1. Make the vault

```bash
docker exec -it bridge lnbridge setup
```

It shows a generated passphrase once. Store it in your password manager now, then type it back. The passphrase
opens everything Bridge keeps; there is no way around it except the recovery code in step 7.

## 2. Sign in

Open the admin page (`https://<your admin name>/ui/`; with Tailscale, the name with `:8443`) and sign in with the
passphrase, letting the password manager fill it in. A signed-in session closes after 15 idle minutes or 60 in all;
the settings page changes both.

## 3. Make the Enable Banking key

Bridge talks to banks through an [Enable Banking](https://enablebanking.com) application of your own.

1. On the **Enable Banking** page, choose "Make the key". Bridge makes it inside the vault. The private half never
   leaves it, so there is no key file to upload or keep.
2. In Enable Banking's control panel, register a new application. When it asks for a public key, paste the one the
   page shows, as text. Add the redirect URL the page shows: `https://<your phone name>/eb/callback`.
3. Type the application id it gives you into the page and save. "Check with Enable Banking" then says whether the
   redirect URL is registered.

Replacing the key later deletes the old key and its application id at once: you register the new public key as a
new application and connect your banks again.

If you already use GoCardless, see [Banks](banks.md#gocardless) instead or as well.

## 4. Connect a bank

On the **Banks** page, choose "Connect a bank", pick the country and the bank, and follow the bank's login. Log in
**in the browser**, not in the bank's app: see [when a bank's app doesn't bring you back](bank-app-does-not-return.md).

The bank sends you back to a short Bridge page on the phone's name. Go back to the admin page: the bank appears on
the Banks page, with the date its consent ends. Bridge fetches nothing yet; only the phone starts a fetch.

## 5. Pair your phone

```bash
docker exec -it bridge lnbridge pair
```

It asks for the passphrase and shows a QR code, with the same text under it. Scan it with LedgerNode, or paste the
text. If the QR doesn't read on your terminal's colours, run it again with `-r plain` or `-r color`. Pairing
happens only here, in a terminal on the host, so no web page sees it.

## 6. The first sync

In LedgerNode, sync. The phone asks for Face ID, Bridge opens the vault, fetches from your banks, hands the phone
its files and closes again. The first sync may take a few minutes.

## 7. A recovery code, if you want one

```bash
docker exec -it bridge lnbridge recovery-code
```

It makes a code that opens the vault in a terminal if the passphrase is lost. Print it and keep it apart from the
host. Running it again replaces the code; the old one stops once the new one is shown.

## 8. Check

```bash
docker exec bridge lnbridge status
```

It shows the vault, the phone, and the last request that reached each port through the ingress. The status page on
the admin page shows the same. Then make a first [backup](backup-and-restore.md).
