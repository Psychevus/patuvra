# Point-in-time recovery (PostgreSQL)

Nightly backups bring a database back to last night. Point-in-time recovery brings it back to **any second** inside
a window you choose (7 days by default): the moment before a bad migration, a wrong `DELETE`, a bug that wrote
garbage for an hour.

```
pctl service pitr main on [--keep-days 7]      # restarts the engine once (a clean shutdown, seconds)
pctl service pitr main                         # status: the window a restore can reach, base backups, archiver, size, growth
pctl service pitr main base                    # a base backup now (the nightly backup takes one anyway)
pctl service pitr main restore --to 2026-12-11T20:15:00Z                          # recover and prove, change nothing
pctl service pitr main restore --to 2026-12-11T23:45:00+03:30 --database shop_production      # beside the live one
pctl service pitr main restore --to 2026-12-11T20:15:00Z --database shop_production --replace --confirm shop_production
pctl service pitr main drop shop_production_before_20261211t2016 --confirm shop_production_before_20261211t2016
pctl service pitr main off                     # stops archiving; the archive volume is kept
```

Bridge shows the window on the Data page ("Any second recoverable"). Its own user may not open the archive, so the server reads
it every ten minutes and Bridge shows that reading. (Up to 0.26 the page called it off for every database.)

## How it works

* **Archive.** The engine copies every finished WAL segment into a volume of its own, `paas-svc-<name>-wal`, mounted
  at `/wal`. While anything is written, a segment is closed at least once a minute (`archive_timeout = 60`), so the
  archive is at most about a minute behind. A segment is synced to disk before it appears under its name; an
  already archived segment with the same bytes counts as archived, a different one is a failure Postgres retries
  and reports, never an overwrite. Segments are stored compressed since 0.26: one closed after a minute is 16 MiB of
  mostly zeros, and an almost idle database used to write 22 GiB of them a day (measured: 16 MiB become 17 KiB). Segments
  an earlier version stored plain stay readable, and the nightly run compresses them where they are. The engine itself
  archives compressed after its next start; `pctl service pitr NAME on` does that now (one short restart). Failures show in `pctl service pitr NAME`, the service's health and Doctor (high).
* **Base backups.** `pg_basebackup` (tar, compressed) into the same volume: one when PITR is turned
  on, then nightly before the platform backup. The WAL written during the backup is streamed beside it
  (`pg_wal.tar.gz`, `-X stream`) through a temporary replication slot, so a database that keeps writing cannot
  remove it before the backup ends (R9-7); the slot holds at most `max_slot_wal_keep_size` (1 GiB), and a backup
  during which more is written fails and is reported. A restore unpacks both parts. Base backups older than `keep_days` are removed, the newest always
  stays, and archived WAL older than the oldest kept base is removed with them.
* **Off the host.** The archive volume is labelled for the nightly host backup (restic), so base backups and WAL
  leave the host every night. Within the host the recovery point is about a minute; after losing the host it is the
  last nightly backup (see docs/services.md and the standby docs for more).
* **Replication rights.** `pg_basebackup` uses the replication protocol over the engine's local socket as the
  superuser. No app role and no network address gets replication rights (`pg_hba`: `local replication postgres`).

## Restore never touches the live engine

`restore --to TIME` (an ISO time with its zone; a bare time is refused rather than guessed):

1. picks the newest base backup that finished before TIME;
2. unpacks it into a new volume and starts a throw-away engine on it: no network at all, read-only root, the
   archive mounted read-only, archiving off, the live engine's memory and settings (recovery needs at least its
   connection and worker settings), counted against the memory budget;
3. replays the archive up to TIME and promotes; if the archive ends before TIME (the newest WAL is still in the live
   engine), it says how far the archive reaches instead of stopping somewhere else;
4. reports the last transaction replayed and every database's tables and rows;
5. only with `--database DB`: copies that database back into the live service
   * by default **beside** the live one as `DB_at_<time>` (owned by the app's role, which can read it; the app keeps
     using `DB`);
   * with `--replace --confirm DB`: the live `DB` is renamed `DB_before_<time>` (kept, connections off) and the
     recovered copy takes its name. The copy is owned by the superuser until it is complete, so the app never
     connects to half a database; the app sees connection errors for as long as the copy loads. If the copy fails,
     the new database is dropped and `DB` is put back as it was;
6. removes the throw-away engine and its volume (`--keep` leaves them for a look).

**A replace that is cut off.** Before the first change, `--replace` writes a journal
(`state/pitr/<service>.replace.json`, fsynced). If the server or pctl dies in the middle, the next watchdog run (or
the next restore) reads the journal and the engine's catalog and settles it: a copy that finished loading gets its
owner and grants, and the swap is complete; anything less is undone (the partial copy dropped, `DB` renamed back,
connections allowed again). One it cannot settle, for example because the engine is down, stays a **high** Doctor
finding and blocks new restores of that service until `pctl service pitr NAME resume` succeeds.

Copies a restore made are listed in the service record and removed with `pctl service pitr NAME drop COPY
--confirm COPY` (a bound database can never be dropped this way).

## Resume after a crash: only what the catalog shows

A replace cut off midway is settled by `pctl service pitr NAME resume` (or the next watchdog run). It does not
trust the journal for what happened: it reads the catalog, acts, and reads the catalog again.

| Journal | Catalog: new db | renamed old db | Resume does | Then it must see |
|---|---|---|---|---|
| restored | yes | yes | finish (grants, connections on) | db present, connections allowed, owner = the app's role, old db kept |
| restored | no | yes | put the old one back | the old name present, connections allowed |
| started | yes | yes | drop the half copy, put the old one back | as above |
| started | no | yes | put the old one back | as above |
| started | yes | no | allow connections (nothing was renamed) | db present, connections allowed |
| any | no | no | nothing it can do | (unsettled) |

When the read-back does not hold, the journal is kept as **unsettled**, Doctor shows a critical finding and nothing
reports success. A journal is refused when it names a database or role that is not this service's, or an old name
pctl would not have made (a forged journal cannot make resume drop another database). After checking by hand:
`pctl service pitr NAME resume --discard-journal`. Settled journals are kept as `*.settled.json`.

**No new replace over an unsettled one (0.21, R8-6).** A restore that would copy back (`--database`) first settles
any journal left for that service; while one is pending or unsettled it copies nothing back and says why. A new
journal is created exclusively (`O_EXCL`, fsynced with its folder), so one replace can never overwrite another's
journal. On 0.20 a second restore over an unsettled journal replaced the live database and lost the first
journal (measured on PostgreSQL 17: `tests/realistic/pitr_e2e.py`, check `unsettled-holds`).

## The whole engine from its archive (`pctl service restore NAME --to`)

The restore above copies **one database** back into a running engine. When the engine itself is gone or its files are
damaged, [`pctl service restore NAME`](services.md#putting-a-service-back-pctl-service-restore-name) rebuilds the whole
cluster. With point-in-time recovery on, that is not limited to last night's backup:

* `--to latest` replays to the **last write that can be read**. Where the damaged engine's volume is still there, it also takes
  the segments that this engine had written and not archived yet; with the volume gone, the archive's end is the end (a
  segment is archived at least once a minute while anything is written). It then reads every row of every database (each page's checksum has to pass) and tries each
  bound app's own login before it lets the service start.
* `--to TIME` (an ISO time with its zone) rebuilds the engine as it was at that moment.
* Where the live volume is lost or damaged **and** the archive holds more than the last backup, a plain `restore` names
  both ways (the backup, or the archive to its end) and does nothing until you choose; `--replace` is needed only when
  the service still holds data of its own (see services.md).
* A base backup that cannot be read is skipped for the one before it (a longer replay, the same result); only when none
  can be read does the restore stop, and it says which. Databases younger than the moment restored to are named and left
  out (an app's next deploy makes its own, empty).

**Archives that a restore set aside stay reachable.** When a `--to` restore puts the damaged engine's files aside, their
archive goes with them (a restore begins a new timeline, so the old line is kept, not overwritten). `pctl service pitr
NAME` lists those spans under the live window, and `restore --to TIME` reads them for as long as `keep_days`, so a moment
from before the restore is still reachable afterwards. They are pruned by age like everything else.

## Limits

* PostgreSQL services only. A Supabase plane is restored from its nightly backups.
* A recovery needs at least the memory the engine had when it wrote the archive (PostgreSQL refuses to start recovery
  with fewer connection or worker slots than the WAL was written with). A service made **smaller** could not be restored
  to a moment before that change until 0.26; now the recovering engine always gets as many connection slots as the largest
  service here has, so a point in the past is reachable whatever the service's memory is today.
* The window is limited by disk: a busy database writes many segments. `pctl service pitr NAME` shows the archive's
  size and what a day adds; `pctl service pitr NAME on --keep-days N` changes how long it is kept, without a restart.
* **The window can have holes.** A segment that is missing (archiving was off for an hour, a file was lost) ends what
  can be reached from the base before it. The status then lists every unbroken span, the
  doctor reports the hole, and a restore to a time inside it is refused with the times that work. Until 0.25 it promised the whole width.
* Proven on real PostgreSQL 17 in `tests/realistic/pitr_e2e.py` (archive, restore to a second between two writes,
  beside, replace, a replace killed midway and undone, refusals, pruning, dropping a copy).
