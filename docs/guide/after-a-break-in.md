# After a break-in

If someone may have broken into the host, or a copy of the disk that includes `/identity` (Bridge's key) has been
lost, assume they can answer your phone as Bridge. While the vault was open on the broken host, everything in it
was exposed; what was on a lost copy stays readable to whoever opens it. These steps stop what comes next.

## Steps

1. **Stop Bridge** on the old host: `docker compose stop` in `deploy/`.
2. **Start it on a clean host**, built from this repository, with your data and **without** `/identity`: restore
   your most recent [backup](backup-and-restore.md), or copy only the `data` volume. You need it to disconnect the
   banks in the next step.
3. **Disconnect every bank** on the Banks page, or revoke the consents at each bank.
4. **Delete the provider credentials**: the Enable Banking application's key in Enable Banking's control panel, and
   the GoCardless secret at GoCardless.
5. **Start over**:

   ```bash
   docker exec -it bridge lnbridge reset
   docker exec -it bridge lnbridge setup
   ```

   then the [first run](first-run.md): a new passphrase, a new Enable Banking key, the banks, `pair`, a new recovery
   code.
6. **Delete old backups**: they open with the old passphrase and recovery code.

## Why each step

- Without the old `/identity`, and after a new `setup`, Bridge has a new key: your phone pins it when you pair, so
  the stolen key no longer answers it.
- A reset makes a new vault, so the old passphrase, recovery code and phone credential open nothing new.
- The banks' consents and the provider keys may have been read on the broken host; only revoking them at the
  source ends them.

What Bridge protects and what it doesn't is in [the threat boundary](../../spec/threat-boundary.md), sections 3
and 4.
