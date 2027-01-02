# Runbook: backup and restore

## Set it up

A new installation backs up nothing until you say where to. Do this once, before the first app that matters:

```bash
sudo sh -c 'umask 077; cd /etc/paas; touch backup.env; [ -s keys/restic.pass ] || openssl rand -base64 33 > keys/restic.pass'
sudoedit /etc/paas/backup.env
```

The first line makes the password that encrypts everything, once: without it nobody reads the backups, you included. It goes
into the [recovery kit](#the-keys-a-restore-needs-never-in-a-backup-recovery-kit) with the other keys and into no backup.
`backup.env` names that password and the place, one of these:

```bash
RESTIC_PASSWORD_FILE=/etc/paas/keys/restic.pass

# any S3, Cloudflare R2 included: one repository a month, which a lock can protect (below)
RESTIC_REPOSITORY_BASE=s3:https://HOST/BUCKET
RESTIC_EPOCH=monthly
AWS_ACCESS_KEY_ID=…             # a key that may read, write and delete objects in this bucket, and change no setting of it
AWS_SECRET_ACCESS_KEY=…

# an SFTP server
RESTIC_REPOSITORY=sftp:USER@HOST:/srv/patuvra

# a directory of this server: a start; it is lost with the server
RESTIC_REPOSITORY=/var/backups/paas/repository
```

**SFTP** needs a key of its own. The nightly job does not see root's `~/.ssh`, so it goes with the platform's keys:

```bash
sudo ssh-keygen -q -t ed25519 -N '' -C backups -f /etc/paas/keys/backup_key
ssh-keyscan -t ed25519 HOST | sudo tee /etc/paas/keys/backup_known_hosts
sudo ssh-keygen -lf /etc/paas/keys/backup_known_hosts    # must be what the other server says: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
sudo cat /etc/paas/keys/backup_key.pub                   # on the other server, in USER's ~/.ssh/authorized_keys, after:  restrict,command="internal-sftp"
```

Then the first run, the same once more as the nightly job makes it, and the keys off this server:

```bash
sudo pctl backup run --verify         # makes the repository, stores everything, reads a tenth of it back
sudo systemctl start paas-backup      # must end without an error
sudo pctl recovery-kit --passphrase   # copy the file off the server and confirm it (below)
```

A local repository belongs in a directory only root writes, such as `/var/backups/paas` (0700): never below `/run/paas` or a
folder of `/var/lib/paas` that the console broker writes, nor below another directory its user or anyone may change. There,
whoever takes the broker over removes the repository with one rename; restic's password keeps snapshots from being read or
forged, not from being deleted. The doctor reports such a repository (high) and names the directory.

## What a backup holds

In this order (one night is one **recovery point**, a record that names what belongs together):

1. a dump of every database of every data service, the engine's own `postgres` database included, each from one snapshot
   and with the evidence a restore is compared with;
2. a consistent copy of every SQLite file in the volumes below, made with SQLite's own backup function while the app
   writes (0.26; a plain file copy of a busy SQLite database is often malformed, and up to 0.25 it was reported as "ok"),
   and since 0.27 of those in the directories apps were given. A volume or directory with more than 500 of them gets
   copies of the 500 that were written last, and the run names the others that were written meanwhile;
3. the files: `/var/lib/paas` (release specs, history, routes, metrics), root's ledger (which release commands ran),
   `/etc/paas` minus its keys, the Docker volumes an app names in `[backup] volumes` (paas.toml) plus those
   labelled `paas.backup=true`, and the [directories of this server](../host-directories.md) apps were given. The list in
   the release that serves counts, so a volume added later is taken from the next run on;
4. the images that were built on this server, of the releases that serve and the ones before them: a restored server does
   not have to build what it ran;
5. the recovery point itself. A night that was cut off before this leaves none, so it is never offered as one.

An external database (Neon, Supabase cloud, any `DATABASE_URL` of your own) is not in these backups: use its provider's.

```bash
pctl backup run            # one run by hand
pctl backup run --verify   # what paas-backup.timer runs each night: the run, then a check of a tenth of the data
pctl backup verify         # restic check --read-data-subset=10%   (--all-data: every byte, hours for a large repository)
pctl backup restore-test   # restore the newest snapshot to a temp dir, compare the apps' files with its SHA256 manifest
pctl recovery list         # the recovery points; --stored: what the repository holds
pctl recovery show         # if this server disappeared now: what comes back, how old it is, what is missing
pctl recovery prove        # what paas-proof.timer runs each week: the restore test, and a drill of every service that is due
```

### What is kept
A repository of its own month (`RESTIC_EPOCH=monthly`) is never pruned from here: whole months expire. Any other
repository is thinned once a week, after a complete run (0.26; before, it grew until the disk was full):

| `platform.toml` | Default | Keeps |
|---|---|---|
| `backup_keep_days` | 8 | everything of the last days; `0` keeps everything for ever |
| `backup_keep_weeks` | 5 | the newest complete recovery point of each week, with all it names |
| `backup_keep_months` | 12 | the same for each month |

The newest snapshot of each kind always stays, and so does whatever is not the platform's. A repository that refuses
deletes keeps everything: `pctl backup status` says so, and the run is still a success.

Dumps go to restic uncompressed since 0.26: restic compresses them itself, and two nights of the same data then share
their blocks. The first run after the upgrade stores the databases once more in full.

### A run is whole or it says what is missing
A run has parts: the repository, the base of a point-in-time archive that is due, each service's databases, then the
files. Every part is tried, also after another one failed, and the run is recorded as **ok**, **partial** or **failed**
with the parts that are missing (0.26; until then a failed dump left the run "succeeded").

- `pctl backup run` ends with an error that names the failed part and the next step, `paas-backup.service` fails, and
  one alert goes out per failed part (`backup.failed`). `backup.incomplete` records the run as a whole.
- `pctl backup status` keeps two times: `last_run` and `last_complete`. Everything that judges freshness (the doctor,
  the protection levels, readiness, the metric `paas_backup_last_success_timestamp_seconds`) uses the last complete one.
- A target that does not answer has 20 minutes: restic asks again for fifteen of them, so a short outage costs nothing.
  Then the run is recorded as failed. When it stops answering during a run, what is stored stays, the parts that were not
  tried are named (`not tried: the backup target stopped answering during this run`), and the run ends instead of
  waiting for each of them. Where `paas-backup.timer` is on, the watchdog starts it again
  one, two and four hours after each such run; after that it is the next night's turn, or yours (`pctl backup run`). The check of the repository afterwards says what it found (`verify.error`).
- One database that cannot be dumped does not stop the others of its service. A database that accepts no connections
  and that no app uses (the copy a `pctl service pitr --replace` keeps) is skipped and named under `skipped` in the
  service's backup record; one an app is bound to is a failure. A dump whose content proof could not be taken is
  still made, and its record says `consistent: false` and why.
- Files that changed while they were copied are named in the run (`in_motion`), and the restore test does not count them
  as damage; one that an app removed during the copy is named too (`vanished`) and is no failure.
- The doctor also looks at each service: "the last dump is N h old" (high, after 30 hours), "no dump yet", and "write
  to volumes that no backup takes" (low) for environments with writable volumes outside `[backup] volumes`.

```bash
pctl backup status                 # what the last run stored, what it did not, and why
journalctl -u paas-backup -n 100   # the run itself
pctl service backup NAME           # one service again, after fixing the cause
```
The restore test compares the apps' files, their volumes and (since 0.27) the directories they were given, with the
manifest **inside that snapshot**, and only when the manifest's SHA-256 equals the `manifest-sha256-…` tag root put on the
snapshot when it wrote the manifest; its entries must lie in the snapshot's own paths. A snapshot from before 0.22 has no
such tag and is reported as not verified (`"why"` says so) until the next `pctl backup run`. The manifest names up to 200,000
files: on a server with more, the rest is in the backup too, and the run, the recovery point and the test say how many files
were not compared (`not_compared`).

A snapshot holding any path the backup never takes (anything but the state directory, `/etc/paas`, a local origin of the
desired state, Docker volumes' `_data` and granted host directories) is not verified either (`foreign_paths`): whoever holds
the repository's password can write such a snapshot, and until 0.23 the console broker could read it (R10-5). Do not restore
it. What the backup took when it ran counts, by root's own record of that run: the server the backup is from may have had
Docker's directory elsewhere, or a directory granted that is not any more (R14-208).

Before 0.22 the test read the manifest in the live state tree, which the console broker can write: an emptied or rewritten
manifest made it report a proven restore that checked nothing (R9-2, docs/threat-model.md).

## Restore something

| Lost | Command |
|---|---|
| the whole server | [disaster-recovery.md](disaster-recovery.md): `pctl recovery restore` |
| a database service whose volume is gone or empty | `pctl service restore NAME`; `--from 2026-12-21` for an earlier dump |
| a database whose files are damaged, while apps use it | `pctl service restore NAME --replace --confirm NAME` (the last backup, or `--to latest` for every write the archive has); what is there is kept beside it, `--kept` goes back |
| a service deleted without `--purge` | `pctl service restore NAME --kept` puts it back on the volume that was kept |
| a service deleted with `--purge` | `pctl service restore NAME` puts it back from its last backup, `--from` from an earlier one |
| rows or tables, at a point in time | [pitr.md](../pitr.md): a copy beside the live database, then `--replace` if you want it |
| the whole engine at a moment, no backup | [pitr.md](../pitr.md): `pctl service restore NAME --to latest` (or `--to TIME`) from its archive |
| files or a SQLite file in an app's volume, or in a directory it was given | `pctl recovery files NAME --to DIR`: [One volume](#one-volume) |
| a volume that is gone from this server | `pctl recovery files APP/ENV/VOLUME --put-back`: [One volume](#one-volume) |
| images that are gone from this server's registry | `pctl recovery images` (0.27): each from the newest backup that has it |
| everything that Docker had | [Docker's data is gone](disaster-recovery.md#dockers-data-is-gone) |

`pctl service restore` never writes over data by itself: it stops while the service's volume exists, unless `--replace
--confirm NAME` tells it to move what is there into a volume of its own first (kept until you remove it; `--kept` puts it
back). It fills an engine without a network, compares every table, sequence and role with what the backup recorded about
itself, and only then starts the service. A difference stops it and removes what it made; `--accept-differences` keeps the
result with the differences named. Cut off, the same command finishes it the same way.

### One volume

An app's files as they were, in a new directory beside what it has now (0.27):

```bash
pctl recovery files                                              # what the newest recovery point has
pctl recovery files shop/production/data --to /root/shop-data    # APP/ENV/VOLUME, as in its paas.toml
pctl recovery files /srv/media --to /root/media                  # a directory it was given
```
`--from 2026-12-21` takes an earlier point, by its time or its id (`pctl recovery list`). Nothing the app has now is touched.
A SQLite file is the consistent copy the backup made of it, a file the app was writing while the backup read it is named,
and the files belong to this server's users, also when the backup is from the server before it. The directory is open to root
only; delete it when you are done.

A file the app does not write goes back while it runs, with `cp -a`. For a database, or for everything, the app stands still, and
the watchdog must not start it again meanwhile:

```bash
v=paas.shop.production.data; old=/root/shop-data/$v
c=$(docker ps -q --filter volume=$v); live=$(docker volume inspect -f '{{.Mountpoint}}' $v)
pctl automation pause watchdog --reason "files of $v"
docker stop $c
rm -f $live/app.db-wal $live/app.db-shm $live/app.db-journal     # these belong to the database that goes
cp -a $old/app.db $live/app.db                                   # everything: cp -a $old/. $live/
docker start $c
pctl automation resume watchdog
```
A volume that is gone, by `docker volume prune` or with its disk, keeps its app down, and nothing is deployed there: it would begin on empty data.
The doctor names it with the two ways on:

```bash
sudo pctl recovery files shop/production/data --put-back    # as the last backup has it; --from takes an earlier one
sudo pctl recovery files shop/production/data --new         # a new, empty one: nobody needs what was in it
```

`--put-back` fills it under another name and gives it its own in one step, so an app never starts on half of it. It refuses while the volume is
there: nothing an app has now is written over. A warm standby has a newer copy than the last backup, until something is put back here and copied
over it: take that one first, as root on the standby from the directory that `docker volume inspect paas.APP.ENV.VOLUME` names. A volume that no
backup takes is made new by the app's next deploy, which says so (`volume.lost`).

Up to 0.26 this was a `restic restore --include` by hand. It took a SQLite file as it was read while the app wrote it, and on a server
that had itself been restored it could answer "0 files" and end well: Docker's directory has the server's own user ids in its name
(R14-211).

After any restore of data that is older than a migration: the platform marks the release commands that ran after it, and
the next deploy of such a release asks instead of skipping them ([rollback.md](../rollback.md#restores)).

## Where backups live, and what that protects (pctl backup status)
| Destination | Survives | Does not survive |
|---|---|---|
| this server: a directory, or a restic REST server on it | accidental deletion of app data, a bad deploy or migration | disk failure, loss of the host, root compromise (root can delete it) |
| Cloudflare R2, bucket-scoped key | + loss of this host | root compromise, unless deletion protection is verified |
| R2 with time-limited locks per monthly repository, verified | + ransomware on this host (for the lock period) | an attacker with your Cloudflare admin login |
| S3 with Object Lock in compliance mode, verified | + an attacker with the storage account's own admin login (for the retention period) | the provider closing the account |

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
| 4 Independently protected, immutable | and nothing on this host can lift the lock. S3 with Object Lock in compliance mode meets it: nobody can shorten what a version is kept for. R2 cannot show it: an admin's token can lift a bucket lock, and proving that the backups' own key cannot needs an account where a refused change is safe to try, so there level 4 reads "not verified", never met by assumption |

Beside the levels: whether a restore test or a clean-machine drill succeeded in the last 35 days. The R2 checks run
against a real bucket only on a server that has one. The release gate has none: there R2 is tested on recorded answers, and
Object Lock on a real S3 server (MinIO).

## The keys a restore needs (never in a backup): recovery kit
The restic password and the host age identity are excluded from every backup by design. Without an
offline copy, a lost host means unreadable backups. Create the kit as the owner, copy it off, open it there once, and say so:
```bash
sudo pctl recovery-kit --passphrase                       # asks twice on your terminal
sudo pctl recovery-kit --to ~/.ssh/patuvra_admin.pub      # or: encrypted to your SSH key
scp root@<host>:/root/<id>-recovery-kit-<date>.age .      # the path the command printed; then delete it on the host
age -d <id>-recovery-kit-<date>.age | tar -xzO RECOVERY.md | head -20      # on your computer: the code is in it
sudo pctl recovery-kit --confirm XXXX-XXXX-XXXX           # back on the server
```
`<id>` is the installation's id: copy the exact `file` the command prints.

**A kit counts once it is confirmed (0.26).** The command used to be enough: a passphrase typed wrong twice, or a file that
never left the server, was "escrowed" all the same. The code inside can only come from somebody who opened the file.
Kits from before 0.26 have none: make a new one after the upgrade. The doctor also says "Restore keys changed since the last
recovery kit" (high) after a rotation.

## Restore from the vault (no server needed)
If the server and its local repository are gone, the vault (docs/vault.md) holds the repository and the
recovery kit, encrypted to the owner's key. On any computer:
1. `python3 vault_restore.py fetch --chat <id> --identity vault.key --signer <fingerprint> --out restore --check`.
   Or use `folder <Telegram Desktop export>`, which needs no bot. The fingerprint is the manifest signer you
   wrote down (Bridge > Recovery, `pctl vault status`, the recovery kit's `RECOVERY.md`); the restore refuses to
   start without it, because the kit it writes is what the new machine trusts (R10-8).
2. Continue below with `RESTIC_REPOSITORY=restore/repo` and `RESTIC_PASSWORD_FILE=restore/kit/keys/restic.pass`.

## Restore drill on a clean machine (poc/backup-drill.sh)
`sudo poc/backup-drill.sh` starts a fresh VM that has only a copy of the repository and a drill kit, restores the whole
server in it with `pctl recovery restore`, reads every byte of the repository, compares every file and database and
decrypts every secret. The result goes into root's record: [disaster-recovery.md](disaster-recovery.md#practise-it).

## Off-server design (R2)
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
What it costs: 30 GB of data with 45-day locks are about 2.6 copies, so 80 GB: a little over a dollar a month at R2's list
price ($0.015 per GB and month when this was written, the first 10 GB free, no fee for reading back).

## Off-server design (any S3 with Object Lock)
AWS, MinIO, Backblaze B2 (through its S3 address), Wasabi and others keep every version of an object for a time you set.
The same monthly repositories as for R2 (`RESTIC_REPOSITORY_BASE=s3:https://HOST/BUCKET`, `RESTIC_EPOCH=monthly`); a path
below the bucket is fine here. From your own computer, once, with an administrator's key:

```
aws s3api create-bucket --bucket BUCKET --object-lock-enabled-for-bucket      # Object Lock cannot be added everywhere later
aws s3api put-object-lock-configuration --bucket BUCKET --object-lock-configuration \
  '{"ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 45}}}'
aws s3api put-bucket-lifecycle-configuration --bucket BUCKET --lifecycle-configuration \
  '{"Rules": [{"ID": "expire", "Status": "Enabled", "Filter": {}, "Expiration": {"Days": 80}, "NoncurrentVersionExpiration": {"NoncurrentDays": 46}}]}'
```

* **Do it before the first backup of a month.** A default retention covers only what is uploaded after it was set; the check
  says so when this month's repository is older.
* **31 days are the least**: a snapshot of the 31st needs what was uploaded on the 1st.
* **Compliance mode** means that nobody deletes a version before its time, you included: a full bucket cannot be emptied
  either. In governance mode whoever holds an administrator's key can; the level then stays "retention verified".
* The key in `backup.env` needs `s3:ListBucket`, `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject` (restic removes its own
  lock files) and `s3:GetObjectRetention`; never `s3:BypassGovernanceRetention`, `s3:PutBucketObjectLockConfiguration`,
  `s3:PutObjectRetention` or `s3:DeleteObjectVersion`.

`sudo pctl backup verify-lock` writes this month's `lockprobe`, tries to delete that version with the backups' own key, also
with the bypass of governance mode, reads how long it is kept, and asks whether that key may change the bucket's own rule (what it
sends is no configuration, and changes nothing). Root does the same after each backup.

**Up to 0.27** nobody asked the last one: with a key that may, what is there is kept, but whoever holds it can leave the next month's
repository without any retention, and the level shown was "immutable" (R15-38). Such a key is called unprotected now. Take the right from it.

#### What your provider really refuses
Every provider says "S3 with Object Lock" of its own server. This project knows MinIO, where a complete backup came back after everything
that the backups' key and the account owner's could do to it, and recorded answers of R2. No other provider was tried (V-PROVIDER-LOCK). Try yours once,
from any computer with `restic`, in **a bucket made for the test**, with the rule and the kind of key that the real one has:

```
tools/provider/backup_lock.py --env test.env --reader reader.env --admin admin.env --out provider-report.json
```

`test.env` is a copy of `backup.env` that names the test bucket; the reader's key may list versions (the backups' own should not); the
administrator's shows whether compliance mode holds against that key too. It writes a small restic repository, tries to destroy it in every way it knows,
fetches it as it was before and has restic read every byte. Each line says what was asked and what was answered; the report
holds no key. It refuses a bucket in which anything else lies. What it wrote stays until its retention ends (less than 100 KB).
It cannot show what the provider does when it closes the account, nor what an administrator can do in the provider's own console.

### When somebody deleted or overwrote the backups
A delete on such a bucket only hides an object, and a write only covers it: what was there before is kept. Read the month
as it was before the attack, from your own computer, with a key that may list versions (`s3:ListBucketVersions`,
`s3:GetObjectVersion`), into a directory, and restore from there:

```
rclone copy --s3-version-at "2026-12-20T00:00:00Z" REMOTE:BUCKET/epoch-2026-12 ./epoch-2026-12
restic -r ./epoch-2026-12 check --read-data
restic -r ./epoch-2026-12 snapshots --tag paas
```

The copy is an ordinary repository: `sudo pctl recovery restore --repository DIR` takes it like any other.
Proven with MinIO, restic and rclone: `tests/realistic/objectlock_e2e.py` overwrites and deletes every object with the account
owner's key, fails to delete one version, and gets every byte back.
