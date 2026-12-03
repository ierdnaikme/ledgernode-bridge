# A lost passphrase

The passphrase opens the vault on the admin page and in the terminal. Nobody can recover it for you: Bridge keeps it
nowhere.

## With the recovery code

```bash
docker exec -it bridge lnbridge reset-passphrase
```

It asks for the passphrase or the recovery code; give the code. It then sets a new passphrase. Store it in your
password manager, and make a new [backup](backup-and-restore.md): old backups still open with the old passphrase and
code, so delete them.

`reset-passphrase` works the same way when you simply want another passphrase.

## Without the recovery code

Nothing on the host opens the vault without the passphrase or the code. Your phone keeps syncing with its own
credential, but no admin page and no terminal command that asks for the passphrase works again. The only way on is
to start over:

1. Revoke the banks' consents where you can without Bridge: in each bank's online banking, under connected apps or
   third-party access, and at your provider (Enable Banking's control panel, or GoCardless). Bridge's own disconnect
   needs the passphrase.
2. Delete everything and set up again:

   ```bash
   docker exec -it bridge lnbridge reset
   docker exec -it bridge lnbridge setup
   ```

   `reset` asks you to confirm and needs no passphrase. It deletes everything Bridge keeps.
3. Do the [first run](first-run.md) again: a new Enable Banking key, the banks, `pair`, and this time a recovery code.

Backups made before the reset belong to the old vault: delete them.
