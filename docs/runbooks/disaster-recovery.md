# Runbook: disaster recovery (host lost)

One command puts a lost server back on a new machine: configuration, desired state, release history, databases,
volumes, the images that were built on the old server, and the apps at the release they had.

**What you need offline:** the recovery kit (below). **What you lose:** what was written after the last complete
recovery point, at most a day with nightly backups; `pctl recovery list` says the exact time. A warm standby loses less:
[standby.md](../standby.md).

## Before you need it

```bash
sudo pctl recovery-kit --passphrase       # or --to ~/.ssh/KEY.pub; copy the file it prints off the server, then delete it there
sudo pctl recovery-kit --confirm CODE     # the code is in RECOVERY.md inside the kit: only who could open it has it
pctl recovery show                        # if this server disappeared now: what comes back, what does not
```

A kit counts only after it was confirmed: until then the doctor says "nobody has opened the recovery kit". It holds the
keys, not the data; the data has to be in a repository that is not on this server (`pctl backup status`).

## Restore

1. A new Ubuntu 24.04 or Debian 12 server, of any provider. Harden SSH first ([ssh-access.md](ssh-access.md)).
2. Install the same version or a newer one ([install.md](../install.md)). Deploy nothing on it.
3. On your computer, open the kit: `age -d kit.age > kit.tgz` (or `age -d -i ~/.ssh/KEY kit.age > kit.tgz`). Copy
   `kit.tgz` to the server.
4. See what would be restored. This changes nothing:

   ```bash
   sudo pctl recovery restore --kit kit.tgz
   ```

   It names the recovery point, its age, the apps, databases and volumes, and what will be missing. The repository was
   copied somewhere else (an external disk, the [vault](../vault.md))? Add `--repository /path/to/repo`. Another point:
   `pctl recovery restore rp-20261222T… --kit kit.tgz`. There is no repository, but an export
   ([export.md](../export.md))? `--repository export:/path/to/export`.
5. Do it, first without starting anything if the old server may still be alive:

   ```bash
   sudo pctl recovery restore --kit kit.tgz --yes              # starts every app at the end
   sudo pctl recovery restore --kit kit.tgz --yes --no-start   # leaves apps and automation off; it prints how to start them
   ```

   It was cut off, or stopped at something? Fix what it names and run `sudo pctl recovery restore --yes`: it goes on
   from there. Until it is whole, every other command that would change something refuses.
6. Look before visitors do: `pctl status`, `pctl doctor`, open an app through the server itself.
7. **Keep the old server off.** Two servers with the same apps, scheduled jobs and tunnel would both answer.
8. Let visitors in. The restore never opens these doors by itself and prints the ones the old server had:
   the tunnel (`systemctl enable --now paas-tunnel.service`), direct HTTPS (`pctl ingress --apply`), private access
   (`pctl access enable`); or point DNS at the new server.
9. The old server had a standby? This one has none: the key between two servers is in no backup and no kit. The restore
   names the standby; `sudo pctl standby pair ADDRESS` makes the pair anew ([standby.md](../standby.md)).
10. Delete `kit.tgz` from the server: it holds every key, unencrypted. The kit you keep stays good, the keys are the same.

What the restore does, in order: the kit's keys; configuration, platform state and the ledger of the release commands;
volumes and granted directories (a SQLite file from its consistent copy); images built on the old server; each database, compared with what its
backup recorded about itself; then the boot. This machine's own files from before are moved to
`/var/lib/paas-recovery/`, not deleted. A migration that ran after the recovery point is not in the restored database;
the platform knows which ones those are and asks before it counts them as done ([rollback.md](../rollback.md#restores)).

A database service that had point-in-time recovery on brings its archive back with the rest, so after the whole-server
restore you are not limited to that recovery point's dump: `pctl service restore NAME --to latest` replays to the last
write the archive holds, and `--to TIME` to any second in its window ([pitr.md](../pitr.md)).

| It says | Do this |
|---|---|
| `this machine is not empty` | use a machine with the platform and nothing else; for one database `pctl service restore NAME`; when only Docker's data is gone: next section |
| `no recovery point is complete` | it names the newest one and what it lacks: restore that one by its id, knowing the gap |
| `services_failed: …` | an earlier dump of that service: `pctl service restore NAME --from 2026-12-21`, then `pctl recovery restore --yes` |
| a database `differs` from its record | read what differs; `--accept-differences` keeps it as restored |
| `images_not_pulled: …` | it says for each what makes it again; then `pctl boot`, which fetches them and starts these apps |

## Docker's data is gone

The volumes, the containers and the images are all in Docker's directory: `/var/lib/docker`, or `data-root` in `/etc/docker/daemon.json`. Where
that is on a disk of its own, the server can start without it. Since 0.27 Docker then does not start, and `pctl doctor` names the disk. If Docker
runs all the same, it works in an empty directory. The platform sees that and tells you once (`host.docker_data_away`); it starts, deploys and
heals nothing on empty data, and what is pushed waits. A backup of that time is `partial` and never pushes out a complete one.

**Look for the disk first.** What is on it is unharmed, and is up to a day newer than the last backup:

```bash
lsblk -f; grep -v '^#' /etc/fstab
sudo mount /var/lib/docker         # the place the doctor names; the answer says why it was not mounted
sudo reboot
```

Everything serves as before, and what was pushed meanwhile goes live by itself.

**The disk is gone for good.** The platform's records, Git and all settings are on the server's own disk, so this is no restore of the whole
server. Only what Docker had comes out of the backups:

1. In `/etc/fstab`, put a new disk in the place of the dead one, or take its line out. Then `sudo reboot`. While the line of a disk that is not
   mounted is there, the commands below refuse: what they put back would be hidden as soon as it is.
2. The databases, one by one: `pctl service list`, then `sudo pctl service restore NAME`. A Supabase plane is one of them.
3. The images of this server's own registry: `sudo pctl recovery images`. It names those that are in no backup, because they were made after the
   last one, and what makes each of them again.
4. The files of the apps: `sudo pctl recovery files` lists the volumes, `sudo pctl recovery files APP/ENV/VOLUME --put-back` puts one of them in
   its place as the last backup has it. `--new` makes an empty one, for a volume that is in no backup or that nobody needs.
5. `sudo pctl doctor` names what is still missing, and the command for each. When nothing is: `sudo pctl backup run`.

An app starts as soon as the last thing that it needs is back; the order does not matter.

## Backups made before 0.26

A server that ran 0.25 or older can be put back with the release you install now, from that version's kit and repository. The command is the
same. Those versions had no recovery points, so the restore takes the newest snapshot of the files and calls it `snapshot-…`. The databases
come back as of the same night: that night's dumps are found by their tags, and restic compares their bytes; what a newer backup records about
each table, and the restore compares, does not exist for them. Another night: `pctl recovery restore snapshot-1a2b3c4d`, with the first eight
characters of the snapshot that `restic snapshots --tag paas` prints (its environment: next section), or with the time it prints beside it.

A server that ran 0.26 or newer and then went back to such a version has both in its repository: its recovery points, and the nights since. The
restore takes the newest night and names the last recovery point, which is older and has the images of its time:
`pctl recovery restore rp-…` takes that one.

What these backups do not hold stays for you, in this order:

1. **The key that signs desired state, and the registry for images made here.** `sudo pctl setup --apply` makes both and enters the key in
   `/etc/paas/allowed_signers`. The images below need them.
2. **The deploy keys** of private repositories: `sudo pctl repo connect APP ADDRESS` makes a new one for the app and says where it goes; once
   more, and it says `readable`.
3. **The images** that were built on the old server, imported or uploaded to it. `images_not_pulled` names each and what makes it again:
   `sudo pctl autodeploy run APP --retry` for an app that is built here from its repository or copied from another registry, its workflow once
   more where that uploads the image, the import again under the same name, or your own push. Then `sudo pctl boot`.
4. **What was switched on.** `sudo ./install.sh --finish` in the release's directory turns the timers and Bridge on. The doors (tunnel, direct
   HTTPS, private access) stay closed until you open them, step 8 above.
5. **The accounts of Bridge**, and its address on the web: `sudo pctl access web host --host NAME`, `sudo pctl access web setup` for your own
   password and code, then `sudo pctl users invite EMAIL` for everybody else.
6. **The database `postgres`**, if somebody had put tables into it: those versions left it out of every backup.

`younger_dumps` names a service whose last dump is not of that night, and a Supabase plane whose parts belong together: it came back as of the
backup its records name. To look at the younger one first: `restic snapshots --tag svc:NAME`, with the environment of the next section.

Then make a backup (`sudo pctl backup run`) and a new recovery kit: from here on everything above is in them.

## With restic alone

When the platform cannot be installed, the backups are ordinary restic repositories, and any computer with restic and age
reads them. `RECOVERY.md` in the kit has these commands with your target and the names filled in.

1. `tar -xzf kit.tgz; set -a; . ./etc/backup.env; RESTIC_PASSWORD_FILE=keys/restic.pass; set +a`. With `RESTIC_EPOCH=monthly`
   each month is its own repository: `export RESTIC_REPOSITORY=$RESTIC_REPOSITORY_BASE/epoch-YYYY-MM`, the newest month. For an
   SFTP target every command below starts with
   `restic -o sftp.args='-i keys/backup_key -o UserKnownHostsFile=keys/backup_known_hosts'` instead of `restic`.
2. `restic check --read-data`, then `restic snapshots --tag paas`. Take the newest snapshot whose paths are only the
   platform's: the state directory, its ledger, `/etc/paas`, the state repository, Docker volumes' `_data`, granted host
   directories. One with any other path was not written by `pctl backup run` (R10-5) and is never restored.
3. `restic restore ID --target ./restored`, into an empty directory, never onto `/`. It holds the configuration (`etc/paas`), the
   releases (`var/lib/paas`), each app's files (`var/lib/docker/…/volumes/VOLUME/_data`), and where it was on the server the
   state repository: `git clone ./restored/srv/git/state.git`. A SQLite file that an app was writing is whole only in the copy
   SQLite made of it, below `var/lib/paas-ledger/`: `restic dump --tag recovery-point latest recovery-point.json` names each
   under `files.sqlite`, its `path` and its `copy`. Leave out a `-wal`, `-shm` or `-journal` beside the file it takes the place of.
4. The databases are snapshots of their own, tagged `svc:<service>` and `db:<database>`:
   `restic dump --tag db:shop_production latest services/main/shop_production.dump > shop.dump`, then `pg_restore`; a Valkey
   service: `restic dump --tag svc:cache latest services/cache/dump.rdb > dump.rdb`.
5. An app's secrets are in the state repository, encrypted to the server's key too:
   `age -d -i keys/host.agekey apps/shop/secrets.production.env.age`.

A kit from before 0.23 has no `integrations.agekey`: the integrations' store was encrypted to the old host's key. Install
that kit's `host.agekey`, delete `/etc/paas/keys/integrations.moved` and run `pctl integrations rekey` once, or connect
the integrations again in Bridge.

## Practise it

A plan nobody ran is a guess. Every quarter, one of these:

* `sudo poc/backup-drill.sh` on this server, when it has `/dev/kvm`, 5.5 GB of free memory and 14 GB of free disk: a fresh
  VM gets a drill kit and the repository, restores everything, reads every byte of the repository, compares every file
  and database, and decrypts every secret. No app is started in there. The result is recorded here by itself.
* By hand, on a server rented by the hour: steps 1 to 6 with `--no-start`, against the real repository. Keep the
  result and record it on the old server, with the time it took:

  ```bash
  sudo pctl --json recovery restore --kit kit.tgz --yes --no-start > restore.json      # on the rented server
  sudo pctl backup note-drill --result restore.json                                    # on the old one
  ```

Bridge's readiness check and `pctl recovery show` tell when that last passed. The release gate does it with two machines
for every version (`poc/lost-server-guest.sh`), and each week the server proves on itself that the newest recovery
point can be read back and that every database's dump restores (`paas-proof.timer`, `pctl recovery prove`).

## The state repository

With a remote (GitHub, GitLab, Gitea) desired state is there as well, encrypted secrets included. Without one it exists
on the server and in its backups only: `pctl setup` connects one.
