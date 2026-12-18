# Runbook: disaster recovery (host lost)

Target: RTO <= 60 min, RPO <= 24 h for volumes (DB providers have their own PITR).
Needed offline: age recovery identity, restic password, R2 credentials, Cloudflare tunnel
credentials (age-encrypted in Git), state-repo deploy key.

1. New Ubuntu 24.04 or Debian 12 VPS (any provider). Harden SSH first.
2. `git clone` the platform repo; `sudo PAAS_MODE=production host/bootstrap.sh`.
3. Re-encrypt: add the new host's recipient (`/etc/paas/keys/host.recipient`) to
   `keys/recipients.txt` in the state repo and re-encrypt secrets with the recovery identity
   (`age -d -i recovery.agekey f.age | pctl secrets encrypt --recipients ... --out f.age`).
4. Put `/etc/paas/backup.env` back (with `RESTIC_REPOSITORY_BASE` and `RESTIC_EPOCH=monthly`, each month is its own
   repository: export `RESTIC_REPOSITORY=$RESTIC_REPOSITORY_BASE/epoch-YYYY-MM` of the newest month, as the recovery
   kit says); `restic snapshots --tag paas` and pick the newest snapshot whose paths are only
   the platform's (the state directory, `/etc/paas`, Docker volumes' `_data`, granted host directories); one with any
   other path was not written by `pctl backup run` (R10-5) and is never restored. Then
   `restic restore <id> --include /var/lib/paas --target /` (release history + routes), then restore volumes
   (backup-restore.md). Never restore a whole snapshot onto `/`.
5. The integrations (Cloudflare, GitHub, R2, notifications): restore `/etc/paas/integrations` from the same snapshot
   and install the kit's `keys/integrations.agekey`, `integrations.recipient` and `integrations.moved` to
   `/etc/paas/keys` (0400), replacing the ones bootstrap made. A kit from before 0.23 has none of them: the store
   was encrypted to the old host's key, which that kit holds; with it installed as `host.agekey` (the kit's own
   step 4), delete `integrations.moved` and run `pctl integrations rekey` once. Without either, connect them again
   in Bridge > Integrations.
6. `pctl reconcile` (deploys everything from Git), `pctl audit`, `pctl status`.
7. Start cloudflared with the same tunnel credentials: traffic moves, no DNS change.
8. Stop the tunnel connector on the old host if it is still alive.
Drill: quarterly on an hourly-billed VPS; write down the measured time to recovery next to this runbook.
`poc/backup-drill.sh` proves the restore half (a copy of the backups and the recovery kit, on a machine that
has never seen this host) and Bridge's readiness check shows when it last passed.

## Off-server copy of the platform repository (until a private Git remote is approved)
The platform repo lives only on this host. Recovery must not depend on it, so a verified
**git bundle** (whole history, all refs, no secrets: repo scanned for keys/tokens, host IPs
and personal data before every bundle) is handed to the owner out of band:

```bash
cd /root/platform && git bundle create /root/platform-evidence/patuvra-$(date +%F).bundle --all
git bundle verify /root/platform-evidence/patuvra-$(date +%F).bundle
sha256sum /root/platform-evidence/patuvra-*.bundle
```
Restore anywhere (no network, no account needed):
```bash
git clone patuvra-YYYY-MM-DD.bundle platform && cd platform && git log --oneline -3
python3 -m unittest discover -s tests/unit      # sanity check before using it
```
Once approval A5 (private GitHub repo) is given, push there and keep the bundle as a second,
offline copy. The state repository (desired state, encrypted secrets) is separate and must be
backed up the same way once it holds real applications.
