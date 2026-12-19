# Runbook: backup and restore

Configuration: `/etc/paas/backup.env` (root 0600): RESTIC_REPOSITORY, RESTIC_PASSWORD_FILE,
and for R2: AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY of a token limited to object read/write
on the backup bucket (no bucket-config permission). The restic password and the age recovery
identity are also stored offline (password manager). `/etc/paas/keys` is never backed up.
A local repository (a path in RESTIC_REPOSITORY) belongs in a directory only root writes, such as
`/var/backups/paas` (0700): never below `/var/lib/paas` or `/run/paas`, which the console broker writes, nor below
a directory its user or anyone may change. There, whoever takes the broker over removes the repository with one
rename; restic's password keeps snapshots from being read or forged, not from being deleted. The doctor reports such
a repository (high) and names the directory.

What is backed up: `/var/lib/paas` (release specs, history, routes, metrics), `/etc/paas`
(minus keys), and every Docker volume labelled `paas.backup=true` (from `[backup] volumes` in
paas.toml). Databases on Neon/Supabase: nightly `pg_dump` job per app (roadmap, phase 4).

```bash
pctl backup run            # snapshot (daily via paas-backup.timer, then verify)
pctl backup verify         # restic check --read-data-subset=10%
pctl backup restore-test   # restore the newest snapshot to a temp dir, compare its SHA256 manifest
```
The restore test compares the restored volumes with the manifest **inside that snapshot**, and only when the
manifest's SHA-256 equals the `manifest-sha256-…` tag root put on the snapshot when it wrote the manifest; its
entries must lie in the snapshot's volume paths. A snapshot made before this version has no such tag and is
reported as not verified (`"why"` says so) until the next `pctl backup run`. A snapshot holding any path the backup
never takes (anything but the state directory, `/etc/paas`, a local origin of the desired state, Docker volumes'
`_data` and granted host directories) is not verified either (`foreign_paths`): whoever holds the repository's
password can write such a snapshot, and until 0.23 the console broker could read it (R10-5). Do not restore it. Before, the test read the manifest in
the live state tree, which the console broker can write: an emptied or rewritten manifest made it report a proven
restore that checked nothing (R9-2, docs/threat-model.md).
Restore one volume after data loss (verified in T16):
```bash
mp=$(docker volume inspect paas-<app>-<env>-<vol> -f '{{.Mountpoint}}')
(set -a; . /etc/paas/backup.env; restic snapshots --tag paas)
(set -a; . /etc/paas/backup.env; restic restore <id> --include "$mp" --target /)   # <id>: a snapshot the restore test proved
```
Restore is safe to run while the app is up for additive data; stop the app first
(`docker stop <container>`) for databases or files that are rewritten in place.

## Where backups live, and what that protects (pctl backup status)
| Destination | Survives | Does not survive |
|---|---|---|
| restic REST server on this host (today, PoC target) | accidental deletion of app data, a bad deploy or migration | disk failure, loss of the host, root compromise (root can delete the volume) |
| Cloudflare R2, bucket-scoped key | + loss of this host | root compromise, unless deletion protection is verified |
| R2 with time-limited locks per monthly repository, verified | + ransomware on this host (for the lock period) | an attacker with your Cloudflare admin login |

`pctl backup status` classifies the configured repository; doctor says "Backups never leave this
host" until an off-server target is configured. Append-only on the same host is not ransomware
protection: root can delete the repository directly.

### Protection levels (`protection` in `pctl backup status`, Bridge's Recovery page)

Each level is met only on root's record of something that happened, never on a setting that asks for it
(pctl/backuplevels.py):

| Level | Met when |
|---|---|
| 1 Local backup | a backup run succeeded in the last 36 hours |
| 2 Remote backup | and it wrote off this server, or a fresh copy of the whole repository was delivered elsewhere |
| 3 Remote, retention verified | and root, with the backups' own key, tried to delete this month's probe object in that bucket and was refused (`sudo pctl backup verify-lock`); a lock rule that was only configured does not count, nor does a token on this host that can change the lock rules |
| 4 Independently protected, immutable | and nothing on this host can lift the lock: Bridge's token was checked, and the backups' own key shown unable to change the rules. The second check is not built (it needs an account where a refused change is safe to try): level 4 reads "not verified", never met by assumption |

Beside the levels: whether a restore test or a clean-machine drill succeeded in the last 35 days. The R2 checks run
against a real bucket only on a server that has one; this project's own release gate has none, so levels 3 and 4
are verified there only by unit tests on recorded answers (external validation pending).

## The keys a restore needs (never in a backup): recovery kit
The restic password and the host age identity are excluded from every backup by design. Without an
offline copy, a lost host means unreadable backups. Create the kit as the owner and copy it off:
```bash
sudo pctl recovery-kit --passphrase                       # asks twice on your terminal
sudo pctl recovery-kit --to ~/.ssh/patuvra_admin.pub      # or: encrypted to your SSH key
scp root@<host>:/root/patuvra-recovery-kit-<date>.age .   # then delete it on the host
```
doctor tracks the key digests: "Restore keys changed since the last recovery kit" (high) after a
rotation.

## Restore from the vault (no server needed)
If the server and its local repository are gone, the vault (docs/vault.md) holds the repository and the
recovery kit, encrypted to the owner's key. On any computer:
1. `python3 vault_restore.py fetch --chat <id> --identity vault.key --signer <fingerprint> --out restore --check`.
   Or use `folder <Telegram Desktop export>`, which needs no bot. The fingerprint is the manifest signer you
   wrote down (Bridge > Recovery, `pctl vault status`, the recovery kit's `RECOVERY.md`); the restore refuses to
   start without it, because the kit it writes is what the new machine trusts (R10-8).
2. Continue below with `RESTIC_REPOSITORY=restore/repo` and `RESTIC_PASSWORD_FILE=restore/kit/keys/restic.pass`.

## Restore drill on a clean machine (poc/backup-drill.sh)
Fresh VM, no Patuvra installed, only (1) a copy of the repository and (2) a recovery kit:
full `restic check --read-data`, restore, SHA-256 manifest of protected volumes, the state repository
history, and decryption of every age-encrypted secret in it. 2026-12-02: all checks ok
(266 files, 79 state commits, 0 manifest mismatches). With R2 the VM reads the bucket directly.

## Off-server design (R2, approval A7)
1. Prefer a separate Cloudflare account for backups. The host must never hold an R2 admin token.
2. **Rolling monthly repositories, time-limited locks** (no permanent locks):
   * `/etc/paas/backup.env` sets `RESTIC_REPOSITORY_BASE=s3:https://<account>.r2.cloudflarestorage.com/<bucket>`
     and `RESTIC_EPOCH=monthly`. Each calendar month writes to a fresh repository `epoch-YYYY-MM/`, so a
     snapshot only references objects uploaded in its own month (the first backup of a month is a full one).
   * `pctl backup lock-rules --lock-days 45 --months 24` prints the R2 rules: one age-based lock per
     monthly prefix (`config`, `keys/`, `data/`, `index/`, `snapshots/`, and the month's own `lockprobe`
     object beside its repository, which restic never reads), one for the `lockprobe/` of versions before 0.24,
     and a lifecycle rule that deletes a month after lock days + 35. Rules made before 0.24 have no month's
     probe: make and apply them again. Apply them once from your computer with
     an admin token (`wrangler r2 bucket lock set BUCKET --file rules.json`), then regenerate before the
     printed date. `locks/` is never locked, and there is never a bucket-wide rule.
   * Bounded storage: at most about (lock days + 35) / 30 full copies plus daily changes. No prune is
     ever needed. An epoch can still be removed early by you (lift its rule with the admin token), never
     by the host.
3. Host token: Object Read & Write limited to the bucket (the AWS_* keys of `backup.env`). After each backup root
   writes this month's `epoch-YYYY-MM/lockprobe` with that key and tries to delete it: the delete must be refused
   (409). `sudo pctl backup verify-lock` does the same at once, and so does Bridge's "Verify deletion protection"
   (it asks root, in root's own unit). This key is in `backup.env` only: since 0.24 Bridge keeps none (up to 0.23
   its R2 connection held one in the store its broker decrypts; remove it with `sudo pctl integrations disconnect
   r2`, and revoke it in Cloudflare unless `backup.env` uses the same one).
   Bridge says "Backups cannot be deleted from this host" only for this month's repository in the bucket the backups
   write to (R11-37: until 0.24 any refused delete in `lockprobe/` of the connected bucket counted).
4. Escrow off the host: the repository password (the recovery kit), a read-only token, this runbook.
5. After a suspected compromise: rebuild the host, start NEW repositories with a new password (the old
   one was known to the host), and let the old months expire on their own.
Cost: the data is 21 MB today (free tier: 10 GB). At 30 GB with 45-day locks, about 2.6 copies: about
$1.20 per month (storage $0.015/GB-month, no egress or ingress fees).
